package uup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type accessClass uint8

const (
	catalogRead accessClass = iota
	delivery
	administration
)

type routeDef struct {
	operation, method, pattern string
	access                     accessClass
}

var endpoints = []routeDef{
	{"discover", "GET", "/", catalogRead},
	{"openapi", "GET", "/v1/openapi.json", catalogRead},
	{"listOptions", "GET", "/v1/options", catalogRead},
	{"listUpdates", "GET", "/v1/updates", catalogRead},
	{"getRevision", "GET", "/v1/updates/{id}/revisions/{revision}", catalogRead},
	{"listVariants", "GET", "/v1/updates/{id}/revisions/{revision}/variants", catalogRead},
	{"listFiles", "GET", "/v1/updates/{id}/revisions/{revision}/files", catalogRead},
	{"resolveLinks", "POST", "/v1/updates/{id}/revisions/{revision}/download-links", delivery},
	{"syncCatalog", "POST", "/v1/admin/sync", administration},
}

type resource struct {
	routeDef
	id, key  string
	revision uint32
}

func (s *Server) match(r *http.Request) (resource, bool) {
	if r.URL.RawPath != "" || len(r.URL.Path) > 512 {
		return resource{}, false
	}
	p := r.URL.Path
	if prefix := s.cfg.APIPrefix; prefix != "/" {
		switch {
		case p == prefix:
			p = "/"
		case strings.HasPrefix(p, prefix+"/"):
			p = p[len(prefix):]
		case s.cfg.ProxyRouteRoot != "" && s.trusted(peerIP(r.RemoteAddr)):
			if p != "/" {
				suffix, ok := strings.CutPrefix(p, s.cfg.ProxyRouteRoot)
				if !ok {
					return resource{}, false
				}
				p = "/" + suffix
			}
		default:
			return resource{}, false
		}
	}
	parts := strings.Split(p, "/")
next:
	for _, ep := range endpoints {
		pat := strings.Split(ep.pattern, "/")
		if len(parts) != len(pat) {
			continue
		}
		m := resource{routeDef: ep}
		for i, want := range pat {
			v := parts[i]
			switch want {
			case "{id}":
				if len(v) != 36 || !validID(v) {
					continue next
				}
				m.id = v
			case "{revision}":
				n, e := strconv.ParseUint(v, 10, 32)
				if e != nil || n == 0 || strconv.FormatUint(n, 10) != v {
					continue next
				}
				m.revision = uint32(n)
			default:
				if v != want {
					continue next
				}
			}
		}
		if m.id != "" {
			m.key = m.id
			if m.revision != 1 {
				m.key += "_rev." + strconv.FormatUint(uint64(m.revision), 10)
			}
		}
		return m, true
	}
	return resource{}, false
}

type filters struct {
	Query, Architecture, Language, Edition, Cursor string
	Limit                                          int
}
type syncInput struct {
	Architecture string `json:"architecture"`
	ClientBuild  string `json:"clientBuild"`
	Channel      string `json:"channel,omitempty"`
	SKU          *int   `json:"sku,omitempty"`
}
type apiRequest struct {
	resource
	filters
	IDs     []string
	Profile Profile
}

func architecture(s string) bool { return s == "amd64" || s == "arm64" || s == "arm" || s == "x86" }
func readObject(w http.ResponseWriter, r *http.Request, out any, fields ...string) error {
	typ, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" {
		return &apiError{415, "EXPECTED_JSON"}
	}
	const limit = 16 << 10
	if r.ContentLength > limit {
		return &apiError{413, "BODY_TOO_LARGE"}
	}
	reader := http.MaxBytesReader(w, r.Body, limit)
	defer reader.Close()
	raw, e := io.ReadAll(reader)
	if e != nil {
		var tooBig *http.MaxBytesError
		if errors.As(e, &tooBig) {
			return &apiError{413, "BODY_TOO_LARGE"}
		}
		return bad("INVALID_BODY")
	}
	// Both command bodies are flat JSON objects. Match exact field names and reject duplicates.
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return bad("EXPECTED_JSON_OBJECT")
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		name, ok := k.(string)
		if e != nil || !ok || seen[name] {
			return bad("INVALID_BODY")
		}
		seen[name] = true
		known := false
		for _, k := range fields {
			if name == k {
				known = true
				break
			}
		}
		if !known {
			return bad("UNKNOWN_FIELD")
		}
		var v json.RawMessage
		if e = d.Decode(&v); e != nil || string(v) == "null" {
			return bad("INVALID_BODY")
		}
	}
	if _, e = d.Token(); e != nil {
		return bad("INVALID_BODY")
	}
	if _, e = d.Token(); e != io.EOF {
		return bad("INVALID_BODY")
	}
	if e = json.Unmarshal(raw, out); e != nil {
		return bad("INVALID_BODY")
	}
	return nil
}
func parseRequest(w http.ResponseWriter, r *http.Request, m resource) (apiRequest, error) {
	a := apiRequest{resource: m}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		return a, bad("INVALID_QUERY")
	}
	if r.Method == "GET" && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		return a, bad("UNEXPECTED_BODY")
	}
	for k, v := range q {
		if len(v) != 1 {
			return a, bad("DUPLICATE_PARAMETER")
		}
		s := v[0]
		switch {
		case k == "limit" && (m.operation == "listFiles" || m.operation == "listUpdates"):
			n, e := strconv.Atoi(s)
			if e != nil || n < 1 || n > 200 || strconv.Itoa(n) != s {
				return a, bad("INVALID_LIMIT")
			}
			a.Limit = n
		case k == "cursor" && (m.operation == "listFiles" || m.operation == "listUpdates"):
			if s == "" || len(s) > 96 {
				return a, bad("INVALID_CURSOR")
			}
			a.Cursor = s
		case k == "q" && m.operation == "listUpdates":
			a.Query = strings.ToLower(strings.TrimSpace(s))
			if len(a.Query) > 128 {
				return a, bad("QUERY_TOO_LONG")
			}
		case k == "architecture" && m.operation == "listUpdates":
			if !architecture(s) {
				return a, bad("INVALID_ARCHITECTURE")
			}
			a.Architecture = s
		case k == "language" && m.operation == "listFiles":
			a.Language = strings.ToLower(s)
			if a.Language != "neutral" && !langRE.MatchString(a.Language) {
				return a, bad("INVALID_LANGUAGE")
			}
		case k == "edition" && m.operation == "listFiles":
			a.Edition = strings.ToUpper(s)
			if !editionRE.MatchString(a.Edition) {
				return a, bad("INVALID_EDITION")
			}
		default:
			return a, bad("UNKNOWN_PARAMETER")
		}
	}
	if a.Edition != "" && a.Language == "" {
		return a, bad("EDITION_REQUIRES_LANGUAGE")
	}
	if a.Limit == 0 {
		a.Limit = 100
	}
	switch m.operation {
	case "resolveLinks":
		var input struct {
			FileIDs []string `json:"fileIds"`
		}
		if e = readObject(w, r, &input, "fileIds"); e != nil {
			return a, e
		}
		if len(input.FileIDs) < 1 || len(input.FileIDs) > 128 {
			return a, bad("INVALID_FILE_COUNT")
		}
		seen := map[string]bool{}
		for _, id := range input.FileIDs {
			if !sha1RE.MatchString(id) || seen[id] {
				return a, bad("INVALID_FILE_ID")
			}
			seen[id] = true
		}
		a.IDs = input.FileIDs
	case "syncCatalog":
		var in syncInput
		if e = readObject(w, r, &in, "architecture", "clientBuild", "channel", "sku"); e != nil {
			return a, e
		}
		if !architecture(in.Architecture) {
			return a, bad("INVALID_ARCHITECTURE")
		}
		if !strings.HasPrefix(in.ClientBuild, "10.0.") || strings.Count(in.ClientBuild, ".") != 3 {
			return a, bad("INVALID_CLIENT_BUILD")
		}
		ring, ok := map[string]string{"": "RETAIL", "retail": "RETAIL", "release-preview": "RP", "beta": "WIS", "dev": "WIF", "canary": "CANARY"}[in.Channel]
		if !ok {
			return a, bad("INVALID_CHANNEL")
		}
		values := url.Values{"arch": {in.Architecture}, "build": {in.ClientBuild}, "ring": {ring}}
		if in.SKU != nil {
			values.Set("sku", strconv.Itoa(*in.SKU))
		}
		a.Profile, e = ParseProfile(values, "")
		if e != nil {
			return a, e
		}
		if a.Profile.Build != in.ClientBuild {
			return a, bad("INVALID_CLIENT_BUILD")
		}
	}
	return a, nil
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
	m, ok := s.match(r)
	if !ok {
		sendError(w, &apiError{404, "ROUTE_NOT_FOUND"})
		return
	}
	preflight := r.Method == "OPTIONS" && r.Header.Get("Access-Control-Request-Method") == m.method
	if r.Method != m.method && !preflight {
		h.Set("Allow", m.method+", OPTIONS")
		sendError(w, &apiError{405, "METHOD_NOT_ALLOWED"})
		return
	}
	if len(r.URL.RawQuery) > 4096 {
		sendError(w, &apiError{414, "QUERY_TOO_LONG"})
		return
	}
	public := m.access == catalogRead
	privileged := m.access == administration || (m.access == delivery && s.wu != nil && (s.wu.ticketFile != "" || s.wu.LocationsDir != "") && !s.cfg.PublishAuthorizedLinks)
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
			case "", "authorization", "content-type", "if-none-match":
			default:
				sendError(w, bad("UNSUPPORTED_CORS_HEADER"))
				return
			}
		}
		h.Set("Access-Control-Allow-Methods", m.method)
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-None-Match")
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
			sendError(w, &apiError{403, "ACCESS_DISABLED"})
		}
		return
	}
	a, e := parseRequest(w, r, m)
	if e != nil {
		sendError(w, e)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.RequestTimeout)*time.Second)
	defer cancel()
	p, e := s.answer(ctx, r, a)
	if e != nil {
		sendError(w, e)
		return
	}
	if public {
		h.Set("Access-Control-Expose-Headers", "ETag")
		h.Set("Cache-Control", fmt.Sprintf("public, max-age=%d", max(0, int(time.Until(p.until).Seconds()))))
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
func encode(data any, public bool, until time.Time) (reply, error) {
	var b []byte
	var e error
	if raw, ok := data.(json.RawMessage); ok {
		b = raw
	} else {
		b, e = json.Marshal(data)
		if e != nil {
			return reply{}, e
		}
		b = append(b, '\n')
	}
	p := reply{body: b, until: until}
	if public {
		p.etag = fmt.Sprintf("\"%x\"", sha256.Sum256(b))
	}
	return p, nil
}
