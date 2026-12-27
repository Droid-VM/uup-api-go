package uup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Server struct {
	db                                        *Store
	wu                                        *Client
	cfg                                       ServeConfig
	cache                                     *memo
	requests, workers, reads, online, indexes chan struct{}
	ingress, originIPs                        *ipLimit
	entryGate                                 sync.Mutex
	entryBucket                               bucket
	gate                                      sync.Mutex
	originBucket                              bucket
	pauseUntil                                time.Time
	admin                                     [32]byte
	hasToken                                  bool
	trust                                     []netip.Prefix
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
	s := &Server{db: db, wu: c, cfg: cfg, cache: newMemo(int64(cfg.CacheMiB)<<20, time.Duration(cfg.RequestTimeout)*time.Second), requests: make(chan struct{}, cfg.MaxRequests), workers: make(chan struct{}, cfg.MaxWorkers), reads: make(chan struct{}, cfg.MaxWorkers), indexes: make(chan struct{}, cfg.MaxWorkers), online: make(chan struct{}, cfg.MaxUpstream), ingress: newIPLimit(float64(cfg.IPRate), float64(cfg.IPBurst)), originIPs: newIPLimit(1, 2)}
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

// linksUntil says how long a revision's links may be handed out: up to ttl, but
// only while the earliest expiring link has at least half of its remaining life
// left, so that clients get time to use it. Microsoft issues some links without
// an expiry (Expire 0); those do not limit the rest. A link that has already
// expired is refused by resolve, so ask again soon instead of keeping it.
func linksUntil(m map[string]location, now time.Time, ttl time.Duration) time.Time {
	for _, l := range m {
		if l.Expire == 0 {
			continue
		}
		left := time.Unix(l.Expire, 0).Sub(now)
		if left <= 0 {
			left = time.Minute
		}
		ttl = min(ttl, left/2)
	}
	return now.Add(ttl)
}

// Every miss fetches the links of the whole revision, however few are wanted.
func (s *Server) cachedLocations(ctx context.Context, ip netip.Addr, id string, info Info, scope, ver string) (links, error) {
	v, e := s.cache.getKeep(ctx, "links:"+scope+":"+id+":"+ver, s.online, func(ctx context.Context) (value, error) {
		if err := s.upstreamAdmission(ip); err != nil {
			return value{}, err
		}
		m, e := s.wu.Resolve(ctx, id, info)
		if e != nil {
			s.recordPause(e)
			return value{}, e
		}
		exp := linksUntil(m, time.Now(), time.Duration(s.cfg.LinkTTL)*time.Second)
		n := int64(128)
		for k, l := range m {
			n += int64(len(k) + len(l.URL) + len(l.UUID) + 144)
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
	_ = json.NewEncoder(w).Encode(object{"error": object{"code": strings.ToLower(a.Code), "message": strings.ToLower(strings.ReplaceAll(a.Code, "_", " "))}})
}
