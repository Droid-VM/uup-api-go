package uup

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	db                               *Store
	wu                               *Client
	cfg                              ServeConfig
	cache                            *memo
	requests, workers, reads, online chan struct{}
	ingress, originIPs               *ipLimit
	entryGate                        sync.Mutex
	entryBucket                      bucket
	gate                             sync.Mutex
	originBucket                     bucket
	pauseUntil                       time.Time
	admin                            [32]byte
	hasToken                         bool
	trust                            []netip.Prefix
}

func NewServer(db *Store, client *Client, allowOrigin string) *Server {
	cfg := DefaultConfig()
	cfg.CORSOrigin = allowOrigin
	s, e := NewConfiguredServer(db, client, cfg)
	if e != nil {
		panic(e)
	}
	return s
}
func NewConfiguredServer(db *Store, c *Client, cfg ServeConfig) (*Server, error) {
	if e := cfg.validate(); e != nil {
		return nil, e
	}
	cfg.APIPrefix = strings.TrimSuffix(cfg.APIPrefix, "/")
	if cfg.APIPrefix == "" {
		cfg.APIPrefix = "/"
	}
	s := &Server{db: db, wu: c, cfg: cfg, cache: newMemo(int64(cfg.CacheMiB)<<20, time.Duration(cfg.RequestTimeout)*time.Second), requests: make(chan struct{}, cfg.MaxRequests), workers: make(chan struct{}, cfg.MaxWorkers), reads: make(chan struct{}, cfg.MaxWorkers), online: make(chan struct{}, cfg.MaxUpstream), ingress: newIPLimit(float64(cfg.IPRate), float64(cfg.IPBurst)), originIPs: newIPLimit(1, 2)}
	for _, cidr := range cfg.TrustedProxies {
		p, _ := netip.ParsePrefix(cidr)
		s.trust = append(s.trust, p)
	}
	if cfg.AdminTokenFile != "" {
		h, e := tokenHash(cfg.AdminTokenFile)
		if e != nil {
			return nil, e
		}
		s.admin = h
		s.hasToken = true
	}
	return s, nil
}

type ticketSnapshot struct{}
type reply struct {
	body  []byte
	etag  string
	until time.Time
}
type links struct {
	items map[string]location
	until time.Time
}

func deadline(seconds int) time.Time { return time.Now().Add(time.Duration(seconds) * time.Second) }
func (s *Server) cachedBuilds(ctx context.Context, date bool, ver string) ([]Build, error) {
	v, e := s.cache.get(ctx, "builds:"+strconv.FormatBool(date)+":"+ver, s.reads, func(context.Context) (value, error) {
		bs := s.db.Builds(date)
		n := int64(128)
		for _, b := range bs {
			n += int64(len(b.ID) + len(b.Arch) + len(b.Title) + len(b.Build) + 96)
		}
		return value{data: bs, size: n, until: deadline(s.cfg.MetadataTTL)}, nil
	})
	if e != nil {
		return nil, e
	}
	return v.([]Build), nil
}
func (s *Server) cachedUpdate(ctx context.Context, id, ver string) (*Update, error) {
	v, e := s.cache.get(ctx, "files:"+id+":"+ver, s.reads, func(context.Context) (value, error) {
		u, e := s.db.Get(id)
		if e != nil {
			return value{}, e
		}
		n := int64(1024)
		for k, f := range u.Files {
			n += int64(len(k) + len(f.Name) + len(f.SHA256) + len(f.Size) + 192)
		}
		return value{data: u, size: n, until: deadline(s.cfg.MetadataTTL)}, nil
	})
	if e != nil {
		return nil, e
	}
	return v.(*Update), nil
}
func (s *Server) cachedPacks(ctx context.Context, id, ver string) (Packs, error) {
	v, e := s.cache.get(ctx, "packs:"+id+":"+ver, s.reads, func(context.Context) (value, error) {
		p, e := s.db.Packs(id)
		if e != nil {
			return value{}, e
		}
		n := int64(128)
		for lang, eds := range p {
			n += int64(len(lang) + 128)
			for k, items := range eds {
				n += int64(len(k) + 128 + cap(items)*16)
				for _, item := range items {
					n += int64(len(item))
				}
			}
		}
		return value{data: p, size: n, until: deadline(s.cfg.MetadataTTL)}, nil
	})
	if e != nil {
		return nil, e
	}
	return v.(Packs), nil
}
func (s *Server) cachedLocations(r *http.Request, id string, info Info, scope, ver string) (links, error) {
	v, e := s.cache.get(r.Context(), "links:"+scope+":"+id+":"+ver, s.online, func(ctx context.Context) (value, error) {
		if err := s.upstreamAdmission(s.clientIP(r)); err != nil {
			return value{}, err
		}
		m, e := s.wu.Resolve(ctx, id, info)
		if e != nil {
			s.recordPause(e)
			return value{}, e
		}
		exp := deadline(s.cfg.LinkTTL)
		n := int64(128)
		for k, l := range m {
			n += int64(len(k) + len(l.URL) + len(l.UUID) + 144)
			safe := time.Unix(l.Expire, 0).Add(-30 * time.Second)
			if safe.Before(exp) {
				exp = safe
			}
		}
		return value{data: links{m, exp}, size: n, until: exp}, nil
	})
	if e != nil {
		return links{}, e
	}
	return v.(links), nil
}
func versions(paths ...string) (string, error) {
	var b strings.Builder
	for _, p := range paths {
		st, e := os.Stat(p)
		if errors.Is(e, os.ErrNotExist) {
			b.WriteString("-;")
			continue
		}
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&b, "%d:%d;", st.ModTime().UnixNano(), st.Size())
	}
	return b.String(), nil
}
func (s *Server) versions(path, id string, q url.Values) (string, error) {
	root := s.db.dir
	if path == "/listid" || path == "/fetchupd" && strings.HasPrefix(q.Get("build"), "latest") {
		return versions(filepath.Join(root, "fileinfo/full"), filepath.Join(root, "fileinfo/metadata"))
	}
	if id == "" {
		return "", nil
	}
	full := filepath.Join(root, "fileinfo/full", id+".json")
	meta := filepath.Join(root, "fileinfo/metadata", id+".json")
	return versions(full, full+".gz", meta, meta+".gz", filepath.Join(root, "packs", id+".json.gz"))
}

// Normalize only parameters used by this endpoint. Unknown query parameters never create cache entries.
func canonical(path string, in url.Values) (url.Values, error) {
	q := url.Values{}
	add := func(k, value string) { q.Set(k, value) }
	switch path {
	case "/":
	case "/listid":
		if v := in.Get("search"); v != "" {
			if len(v) > 1024 {
				return nil, bad("SEARCH_NO_RESULTS")
			}
			add("search", v)
		}
		if in.Get("sortByDate") == "1" {
			add("sortByDate", "1")
		}
	case "/listlangs", "/listeditions", "/get":
		id := strings.ToLower(in.Get("id"))
		if id != "" && !validID(id) {
			return nil, bad("INCORRECT_ID")
		}
		if path == "/get" && id == "" {
			return nil, bad("UNSPECIFIED_UPDATE")
		}
		if id != "" {
			add("id", id)
		}
		if path != "/listlangs" {
			lang := strings.ToLower(in.Get("lang"))
			if path == "/listeditions" && !in.Has("lang") {
				lang = "en-us"
			}
			if len(lang) > 48 {
				return nil, bad("UNSUPPORTED_LANG")
			}
			add("lang", lang)
		}
		if path == "/get" {
			mode := param(in, "noLinks", "0")
			if mode != "0" && mode != "1" {
				return nil, bad("INVALID_NOLINKS")
			}
			add("noLinks", mode)
			unique := map[string]bool{}
			for _, k := range []string{"edition", "edition[]"} {
				for _, v := range in[k] {
					if v != "" && v != "0" {
						v = strings.ToUpper(v)
						if !editionRE.MatchString(v) || len(unique) >= 32 {
							return nil, bad("UNSUPPORTED_COMBINATION")
						}
						unique[v] = true
					}
				}
			}
			for _, v := range sortedKeys(unique) {
				q.Add("edition", v)
			}
		}
	case "/fetchupd":
		p, e := ParseProfile(in, "26100.1")
		if e != nil {
			return nil, e
		}
		add("arch", p.Arch)
		ring := p.Ring
		if p.TargetRelease != "" {
			ring += ":" + p.TargetRelease
		}
		add("ring", ring)
		add("flight", p.Flight)
		add("type", p.Type)
		add("sku", strconv.Itoa(p.SKU))
		build := p.Build
		if strings.HasPrefix(strings.ToLower(param(in, "build", "latest")), "latest") {
			build = "latest"
		}
		if p.ThisOnly {
			build += "+thisonly"
		}
		add("build", build)
	default:
		return nil, &apiError{404, "NOT_FOUND"}
	}
	return q, nil
}
func encodeReply(data object, public bool, exp time.Time) (reply, error) {
	data["apiVersion"] = apiVersion
	b, e := json.Marshal(object{"jsonApiVersion": jsonVersion, "response": data})
	if e != nil {
		return reply{}, e
	}
	b = append(b, '\n')
	p := reply{body: b, until: exp}
	if public {
		p.etag = fmt.Sprintf("\"%x\"", sha256.Sum256(b))
	}
	return p, nil
}
func (s *Server) answer(r *http.Request, q url.Values, public bool) (reply, error) {
	path := r.URL.Path
	id := q.Get("id")
	ver, e := s.versions(path, id, q)
	if e != nil {
		return reply{}, e
	}
	scope := ""
	ctx := r.Context()
	if !public {
		if s.wu == nil {
			return reply{}, &apiError{503, "WU_NOT_CONFIGURED"}
		}
		if s.wu.ticketFile != "" {
			t, e := s.wu.ticket()
			if e != nil {
				return reply{}, upstream("WU_TICKET_FILE_ERROR")
			}
			ctx = context.WithValue(ctx, ticketSnapshot{}, t)
			scope = fmt.Sprintf("%x", sha256.Sum256([]byte(t)))
		}
		if path == "/get" && s.wu.LocationsDir != "" {
			v, e := versions(filepath.Join(s.wu.LocationsDir, id+".xml"))
			if e != nil {
				return reply{}, e
			}
			scope += ":" + v
		}
	}
	key := path + "?" + q.Encode() + "\x00" + ver + "\x00" + scope
	slots := s.workers
	if path == "/fetchupd" {
		slots = s.online
	}
	v, e := s.cache.get(ctx, key, slots, func(work context.Context) (value, error) {
		if path != "/" {
			if e := s.db.refresh(); e != nil {
				return value{}, e
			}
		}
		var until time.Time
		data, e := s.route(r.WithContext(work), q, ver, scope, &until)
		if e != nil {
			return value{}, e
		}
		if public {
			until = deadline(s.cfg.MetadataTTL)
		} else if path == "/fetchupd" {
			until = deadline(s.cfg.ScanTTL)
		}
		out, e := encodeReply(data, public, until)
		if e != nil {
			return value{}, e
		}
		ans := value{data: out, size: int64(cap(out.body)), until: until}
		if path == "/fetchupd" {
			// Only the request which performed the import reports newly written records.
			for _, row := range data["updateArray"].([]object) {
				row["fileWrite"] = "NO_SAVE"
			}
			data["fileWrite"] = "NO_SAVE"
			cached, e := encodeReply(data, false, until)
			if e != nil {
				return value{}, e
			}
			ans.first = out
			ans.data = cached
			ans.size = int64(cap(cached.body))
		}
		return ans, nil
	})
	if e != nil {
		return reply{}, e
	}
	return v.(reply), nil
}
func sendError(w http.ResponseWriter, e error) {
	a := &apiError{500, "INTERNAL_ERROR"}
	var known *apiError
	if errors.As(e, &known) {
		a = known
	} else if errors.Is(e, context.DeadlineExceeded) {
		a = &apiError{504, "REQUEST_TIMEOUT"}
	}
	if a.Status == 429 {
		retry := 10
		var c *cooldown
		if errors.As(e, &c) {
			retry = max(1, int((time.Until(c.until)+time.Second-1)/time.Second))
		}
		w.Header().Set("Retry-After", strconv.Itoa(retry))
	}
	if a.Status == 401 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="uup-api"`)
	}
	w.WriteHeader(a.Status)
	_ = json.NewEncoder(w).Encode(object{"response": object{"error": a.Code}, "jsonApiVersion": jsonVersion})
}

// Resolve aliases before authorization, caching and dispatch. Never clean or
// redirect arbitrary paths: only the explicitly listed endpoints are valid.
func (s *Server) routePath(r *http.Request) string {
	if r.URL.RawPath != "" {
		return ""
	}
	p := r.URL.Path
	if prefix := s.cfg.APIPrefix; prefix != "/" {
		switch {
		case p == prefix:
			p = "/"
		case strings.HasPrefix(p, prefix+"/"):
			p = p[len(prefix):]
		case s.cfg.ProxyRouteRoot != "" && s.trusted(peerIP(r.RemoteAddr)):
			root := s.cfg.ProxyRouteRoot
			if p != "/" {
				suffix, ok := strings.CutPrefix(p, root)
				if !ok {
					return ""
				}
				p = "/" + suffix
			}
		default:
			return ""
		}
	}
	if p == "/" {
		return "/"
	}
	switch name := strings.TrimSuffix(p, ".php"); name {
	case "/index":
		return "/"
	case "/get", "/listid", "/listlangs", "/listeditions", "/fetchupd":
		return name
	}
	return ""
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Vary", "Origin")
	select {
	case s.requests <- struct{}{}:
		defer func() { <-s.requests }()
	default:
		sendError(w, busy())
		return
	}
	s.entryGate.Lock()
	ok := s.entryBucket.take(time.Now(), float64(s.cfg.RequestRate), float64(s.cfg.MaxRequests))
	s.entryGate.Unlock()
	if !ok || !s.ingress.allow(s.clientIP(r)) {
		sendError(w, busy())
		return
	}
	path := s.routePath(r)
	if path == "" {
		sendError(w, &apiError{404, "NOT_FOUND"})
		return
	}
	preflight := r.Method == "OPTIONS" && r.Header.Get("Access-Control-Request-Method") == "GET"
	if r.Method != "GET" && !preflight {
		h.Set("Allow", "GET, OPTIONS")
		sendError(w, &apiError{405, "METHOD_NOT_ALLOWED"})
		return
	}
	if len(r.URL.RawQuery) > 8192 || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		sendError(w, bad("INVALID_REQUEST"))
		return
	}
	params, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		sendError(w, bad("INVALID_QUERY"))
		return
	}
	q, e := canonical(path, params)
	if e != nil {
		sendError(w, e)
		return
	}
	public := path != "/fetchupd" && (path != "/get" || q.Get("noLinks") == "1")
	privileged := !public && ((path == "/fetchupd" && !s.cfg.PublicScan) || (s.wu != nil && (s.wu.ticketFile != "" || s.wu.LocationsDir != "") && !s.cfg.PublishAuthorizedLinks))
	origin := r.Header.Get("Origin")
	if public {
		h.Set("Access-Control-Allow-Origin", "*")
	} else if origin != "" {
		if origin == s.cfg.CORSOrigin || s.cfg.CORSOrigin == "*" {
			h.Set("Access-Control-Allow-Origin", origin)
		} else if origin != "http://"+r.Host && origin != "https://"+r.Host {
			sendError(w, &apiError{403, "ORIGIN_NOT_ALLOWED"})
			return
		}
	}
	if preflight {
		if origin == "" || (privileged && s.cfg.CORSOrigin != origin) {
			sendError(w, &apiError{403, "ORIGIN_NOT_ALLOWED"})
			return
		}
		for _, v := range strings.Split(r.Header.Get("Access-Control-Request-Headers"), ",") {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "", "authorization", "if-none-match":
			default:
				sendError(w, bad("UNSUPPORTED_CORS_HEADER"))
				return
			}
		}
		h.Set("Access-Control-Allow-Methods", "GET")
		h.Set("Access-Control-Allow-Headers", "Authorization, If-None-Match")
		h.Set("Access-Control-Max-Age", "300")
		h.Add("Vary", "Access-Control-Request-Method")
		h.Add("Vary", "Access-Control-Request-Headers")
		w.WriteHeader(204)
		return
	}
	if privileged && !s.authorized(r) {
		if s.hasToken {
			sendError(w, &apiError{401, "AUTH_REQUIRED"})
		} else {
			sendError(w, &apiError{403, "ONLINE_ACCESS_DISABLED"})
		}
		return
	}
	if public {
		h.Set("Access-Control-Expose-Headers", "ETag")
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.RequestTimeout)*time.Second)
	defer cancel()
	req := r.Clone(ctx)
	req.URL.Path = path
	p, e := s.answer(req, q, public)
	if e != nil {
		sendError(w, e)
		return
	}
	if public {
		seconds := max(0, int(time.Until(p.until).Seconds()))
		h.Set("Cache-Control", "public, max-age="+strconv.Itoa(seconds))
		h.Set("ETag", p.etag)
		for _, v := range strings.Split(r.Header.Get("If-None-Match"), ",") {
			v = strings.TrimPrefix(strings.TrimSpace(v), "W/")
			if v == "*" || v == p.etag {
				w.WriteHeader(304)
				return
			}
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(p.body)))
	_, _ = w.Write(p.body)
}
