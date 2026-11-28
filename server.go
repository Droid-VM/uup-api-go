package uup

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var versionRE = regexp.MustCompile(`^[0-9]{4,10}(\.[0-9]{1,10})?$`)

func param(q url.Values, k, fallback string) string {
	if !q.Has(k) {
		return fallback
	}
	return q.Get(k)
}
func ParseProfile(q url.Values, latest string) (Profile, error) {
	p := Profile{Arch: strings.ToLower(param(q, "arch", "amd64")), Ring: strings.ToUpper(param(q, "ring", "WIF")), Flight: strings.ToLower(param(q, "flight", "Active")), Build: strings.ToLower(param(q, "build", "latest")), Type: strings.ToLower(param(q, "type", "Production"))}
	if ring, target, ok := strings.Cut(p.Ring, ":"); ok {
		if _, e := strconv.ParseInt(target, 10, 32); e != nil {
			return p, bad("UNKNOWN_RING")
		}
		p.Ring, p.TargetRelease = ring, target
	}
	if build, flags, ok := strings.Cut(p.Build, "+"); ok {
		p.Build = build
		for _, v := range strings.Split(flags, ",") {
			if v == "thisonly" {
				p.ThisOnly = true
			} else {
				return p, bad("UNKNOWN_FLAG")
			}
		}
	}
	switch p.Arch {
	case "all", "arm64", "amd64", "x86", "arm":
	default:
		return p, bad("UNKNOWN_ARCH")
	}
	switch p.Ring {
	case "DEV":
		p.Ring = "WIF"
	case "BETA":
		p.Ring = "WIS"
	case "RELEASEPREVIEW":
		p.Ring = "RP"
	case "RP", "WIF", "WIS", "RETAIL", "CANARY":
	default:
		return p, bad("UNKNOWN_RING")
	}
	switch p.Flight {
	case "active":
		p.Flight = "Active"
		if p.Ring == "RP" {
			p.Flight = "Current"
		}
	case "current":
		p.Flight = "Current"
	case "mainline":
		p.Flight = "Mainline"
	case "skip":
		if p.Ring != "WIF" {
			return p, bad("UNKNOWN_COMBINATION")
		}
		p.Flight = "Skip"
	default:
		return p, bad("UNKNOWN_FLIGHT")
	}
	switch p.Type {
	case "production":
		p.Type = "Production"
	case "test":
		p.Type = "Test"
	default:
		return p, bad("UNKNOWN_TYPE")
	}
	if p.Build == "latest" {
		p.Build = latest
		if p.Build == "" {
			p.Build = "26100.1"
		}
	}
	p.Build = strings.TrimPrefix(p.Build, "10.0.")
	if !versionRE.MatchString(p.Build) {
		return p, bad("ILLEGAL_BUILD")
	}
	major, minor, ok := strings.Cut(p.Build, ".")
	if !ok {
		minor = "0"
	}
	n, e := strconv.ParseUint(major, 10, 32)
	if e != nil || n < 9841 {
		return p, bad("ILLEGAL_BUILD")
	}
	m, e := strconv.ParseUint(minor, 10, 32)
	if e != nil {
		return p, bad("ILLEGAL_MINOR")
	}
	p.Build = "10.0." + strconv.FormatUint(n, 10) + "." + strconv.FormatUint(m, 10)
	switch {
	case n >= 26100:
		p.Branch = "ge_release"
	case n >= 22621:
		p.Branch = "ni_release"
	case n >= 22000:
		p.Branch = "co_release"
	case n >= 19041:
		p.Branch = "vb_release"
	default:
		p.Branch = "rs_prerelease"
	}
	sku, e := strconv.ParseUint(param(q, "sku", "48"), 10, 32)
	if e != nil {
		return p, bad("ILLEGAL_SKU")
	}
	p.SKU = int(sku)
	return p, nil
}

type access struct {
	at       time.Time
	resource string
}
type Server struct {
	db    *Store
	wu    *Client
	mu    sync.Mutex
	last  map[string]access
	slots chan struct{}
	cors  string
}

func NewServer(db *Store, client *Client, allowOrigin string) *Server {
	return &Server{db: db, wu: client, last: map[string]access{}, slots: make(chan struct{}, 4), cors: allowOrigin}
}
func (s *Server) reserve(r *http.Request) (func(), error) {
	if s.wu == nil {
		return nil, &apiError{503, "WU_NOT_CONFIGURED"}
	}
	ip, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		ip = r.RemoteAddr
	}
	key := r.URL.Path + "?" + r.URL.Query().Encode()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.last[ip]; ok {
		window := 10 * time.Second
		if key == a.resource {
			window = time.Second
		}
		if now.Sub(a.at) < window {
			return nil, &apiError{429, "USER_RATE_LIMITED"}
		}
	}
	if len(s.last) >= 4096 {
		for k, v := range s.last {
			if now.Sub(v.at) > 10*time.Second {
				delete(s.last, k)
			}
		}
		if len(s.last) >= 4096 {
			return nil, &apiError{429, "USER_RATE_LIMITED"}
		}
	}
	select {
	case s.slots <- struct{}{}:
		s.last[ip] = access{now, key}
		return func() { <-s.slots }, nil
	default:
		return nil, &apiError{429, "USER_RATE_LIMITED"}
	}
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	status := 200
	var data object
	var err error
	switch {
	case r.Method != "GET":
		w.Header().Set("Allow", "GET")
		err = &apiError{405, "METHOD_NOT_ALLOWED"}
	case len(r.URL.RawQuery) > 8192:
		err = bad("INVALID_QUERY")
	default:
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil {
			err = bad("INVALID_QUERY")
			break
		}
		online := r.URL.Path == "/fetchupd.php" || r.URL.Path == "/get.php" && q.Get("noLinks") != "1"
		origin := r.Header.Get("Origin")
		if origin != "" && (origin == s.cors || s.cors == "*") {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		} else if !online {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
			err = &apiError{403, "ORIGIN_NOT_ALLOWED"}
			break
		}
		data, err = s.route(r, q)
	}
	if err != nil {
		var a *apiError
		if errors.As(err, &a) {
			status = a.Status
			data = object{"error": a.Code}
		} else {
			status = 500
			data = object{"error": "INTERNAL_ERROR"}
		}
		if status == 429 {
			w.Header().Set("Retry-After", "10")
		}
	}
	if data == nil {
		data = object{}
	}
	if err == nil {
		data["apiVersion"] = apiVersion
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(object{"response": data, "jsonApiVersion": jsonVersion})
}
func searchBuilds(all []Build, search string) (any, error) {
	if search == "" || len(all) == 0 {
		return all, nil
	}
	pattern := regexp.QuoteMeta(search)
	if strings.HasPrefix(search, "regex:") {
		pattern = strings.TrimPrefix(search, "regex:")
	} else if len(search) >= 2 && strings.HasPrefix(search, "\"") && strings.HasSuffix(search, "\"") {
		pattern = regexp.QuoteMeta(search[1 : len(search)-1])
	} else {
		pattern = strings.ReplaceAll(pattern, " ", ".*")
	}
	if len(pattern) > 1024 {
		return nil, bad("SEARCH_NO_RESULTS")
	}
	rx, e := regexp.Compile("(?i)" + pattern)
	if e != nil {
		return nil, bad("SEARCH_NO_RESULTS")
	}
	arr := []Build{}
	obj := map[int]Build{}
	dense := true
	for i, b := range all {
		if rx.MatchString(b.Title + " " + b.Build + " " + b.Arch) {
			if i != len(arr) {
				dense = false
			}
			arr = append(arr, b)
			obj[i] = b
		}
	}
	if len(arr) == 0 {
		return nil, bad("SEARCH_NO_RESULTS")
	}
	if dense {
		return arr, nil
	}
	return obj, nil
}
func (s *Server) route(r *http.Request, q url.Values) (object, error) {
	if r.URL.Path != "/" && r.URL.Path != "/index.php" {
		if err := s.db.refresh(); err != nil {
			return nil, err
		}
	}
	id := strings.ToLower(q.Get("id"))
	lang := strings.ToLower(q.Get("lang"))
	switch r.URL.Path {
	case "/", "/index.php":
		return object{}, nil
	case "/listid.php":
		builds, e := searchBuilds(s.db.Builds(q.Get("sortByDate") == "1"), q.Get("search"))
		return object{"builds": builds}, e
	case "/listlangs.php", "/listeditions.php":
		p := Packs{}
		var info any = false
		if id != "" {
			if !validID(id) {
				return nil, bad("INCORRECT_ID")
			}
			u, e := s.db.Get(id)
			if e != nil {
				return nil, e
			}
			info = u.Info
			p, e = s.db.Packs(id)
			if e != nil {
				return nil, e
			}
		}
		if r.URL.Path == "/listlangs.php" {
			list, fancy := groupNames(p, "")
			return object{"langList": list, "langFancyNames": fancy, "appxPresent": appx(p), "updateInfo": info}, nil
		}
		if !q.Has("lang") {
			lang = "en-us"
		}
		if _, ok := p[lang]; !ok {
			return nil, bad("UNSUPPORTED_LANG")
		}
		list, fancy := groupNames(p, lang)
		return object{"editionList": list, "editionFancyNames": fancy}, nil
	case "/get.php":
		mode := param(q, "noLinks", "0")
		if mode != "0" && mode != "1" {
			return nil, bad("INVALID_NOLINKS")
		}
		u, e := s.db.Get(id)
		if e != nil {
			return nil, e
		}
		p, e := s.db.Packs(id)
		if e != nil {
			return nil, e
		}
		var eds []string
		for _, v := range append(append([]string{}, q["edition"]...), q["edition[]"]...) {
			if v != "" && v != "0" {
				eds = append(eds, strings.ToUpper(v))
			}
		}
		files, hasUpdates, e := selectFiles(u, p, lang, eds)
		if e != nil {
			return nil, e
		}
		var loc map[string]location
		if mode == "0" {
			release, e := s.reserve(r)
			if e != nil {
				return nil, e
			}
			defer release()
			loc, e = s.wu.Resolve(r.Context(), id, u.Info)
			if e != nil {
				return nil, e
			}
		}
		result := map[string]object{}
		for n, f := range files {
			v := object{"sha1": f.SHA1, "sha256": nil, "size": f.Size.String(), "url": nil, "uuid": nil, "expire": 0, "debug": nil}
			if f.SHA256 != "" {
				v["sha256"] = f.SHA256
			}
			if mode == "0" {
				l, ok := loc[f.SHA1]
				if !ok || l.Expire != 0 && l.Expire <= time.Now().Unix() {
					return nil, upstream("MISSING_FILES")
				}
				v["url"] = l.URL
				if l.UUID != "" {
					v["uuid"] = l.UUID
				}
				v["expire"] = l.Expire
			}
			result[n] = v
		}
		return object{"updateName": u.Title, "arch": u.Arch, "build": u.Build, "sku": u.SKU, "hasUpdates": hasUpdates, "appxPresent": appx(p), "files": result}, nil
	case "/fetchupd.php":
		latest := ""
		if param(q, "build", "latest") == "latest" {
			if bs := s.db.Builds(false); len(bs) > 0 {
				latest = bs[0].Build
			}
		}
		p, e := ParseProfile(q, latest)
		if e != nil {
			return nil, e
		}
		release, e := s.reserve(r)
		if e != nil {
			return nil, e
		}
		defer release()
		arches := []string{p.Arch}
		if p.Arch == "all" {
			arches = []string{"amd64", "x86", "arm64", "arm"}
		}
		found := map[string]*Update{}
		for _, a := range arches {
			p.Arch = a
			items, e := s.wu.Scan(r.Context(), p)
			if e != nil {
				var ae *apiError
				if len(arches) > 1 && errors.As(e, &ae) && ae.Code == "NO_UPDATE_FOUND" {
					continue
				}
				return nil, e
			}
			for k, u := range items {
				if _, seen := found[k]; !seen {
					found[k] = u
				}
			}
		}
		keys := sortedKeys(found)
		sort.SliceStable(keys, func(i, j int) bool { return newer(found[keys[i]].Build, found[keys[j]].Build) })
		if len(keys) == 0 {
			return nil, upstream("NO_UPDATE_FOUND")
		}
		rows := make([]object, 0, len(keys))
		for _, k := range keys {
			u := found[k]
			saved, e := s.db.Save(k, u)
			if e != nil {
				return nil, e
			}
			write := "NO_SAVE"
			if saved {
				write = "INFO_WRITTEN"
			}
			rows = append(rows, object{"updateId": k, "updateTitle": u.Title, "arch": u.Arch, "foundBuild": u.Build, "fileWrite": write})
		}
		out := object{"updateArray": rows}
		for k, v := range rows[0] {
			out[k] = v
		}
		return out, nil
	default:
		return nil, &apiError{404, "NOT_FOUND"}
	}
}
