package uup

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// ServeConfig is populated from defaults, then the JSON config, then explicit CLI flags.
type ServeConfig struct {
	Listen                 string   `json:"listen"`
	Data                   string   `json:"data"`
	APIPrefix              string   `json:"api_prefix"`
	DNS                    string   `json:"dns"`
	TicketFile             string   `json:"ticket_file"`
	LocationsDir           string   `json:"locations_dir"`
	CORSOrigin             string   `json:"cors_origin"`
	TrustedProxies         []string `json:"trusted_proxies"`
	TLSCert                string   `json:"tls_cert"`
	TLSKey                 string   `json:"tls_key"`
	AllowPlainHTTP         bool     `json:"allow_plain_http"`
	PublishAuthorizedLinks bool     `json:"publish_authorized_links"`
	PublicScan             bool     `json:"public_scan"`
	AdminTokenFile         string   `json:"admin_token_file"`
	CacheMiB               int      `json:"cache_mib"`
	MetadataTTL            int      `json:"metadata_ttl_seconds"`
	ScanTTL                int      `json:"scan_ttl_seconds"`
	LinkTTL                int      `json:"link_ttl_seconds"`
	MaxConnections         int      `json:"max_connections"`
	MaxRequests            int      `json:"max_requests"`
	MaxWorkers             int      `json:"max_workers"`
	MaxUpstream            int      `json:"max_upstream"`
	RequestRate            int      `json:"requests_per_second"`
	IPRate                 int      `json:"ip_requests_per_second"`
	IPBurst                int      `json:"ip_burst"`
	UpstreamRate           int      `json:"upstream_jobs_per_second"`
	RequestTimeout         int      `json:"request_timeout_seconds"`
}

func DefaultConfig() ServeConfig {
	return ServeConfig{Listen: "127.0.0.1:8080", Data: "data", APIPrefix: "/", TrustedProxies: []string{}, CacheMiB: 128, MetadataTTL: 60, ScanTTL: 90, LinkTTL: 60, MaxConnections: 256, MaxRequests: 64, MaxWorkers: 6, MaxUpstream: 3, RequestRate: 200, IPRate: 12, IPBurst: 24, UpstreamRate: 2, RequestTimeout: 90}
}
func ReadConfig(path string) (ServeConfig, error) {
	cfg := DefaultConfig()
	f, e := os.Open(path)
	if e != nil {
		return cfg, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return cfg, errors.New("invalid config file")
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	target := &cfg
	if e = dec.Decode(&target); e != nil {
		return cfg, e
	}
	if target == nil {
		return cfg, errors.New("config must be a JSON object")
	}
	if e = dec.Decode(new(any)); e != io.EOF {
		return cfg, errors.New("expected exactly one configuration object")
	}
	return cfg, nil
}

var prefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)+$`)

func (c ServeConfig) validate() error {
	prefix := strings.TrimSuffix(c.APIPrefix, "/")
	if (prefix != "" && !prefixPattern.MatchString(prefix)) || len(c.APIPrefix) > 256 {
		return errors.New("api_prefix must be / or an absolute path such as /api/uup")
	}
	for _, b := range []struct {
		name      string
		v, lo, hi int
	}{
		{"cache_mib", c.CacheMiB, 1, 4096}, {"metadata_ttl_seconds", c.MetadataTTL, 1, 86400}, {"scan_ttl_seconds", c.ScanTTL, 1, 3600}, {"link_ttl_seconds", c.LinkTTL, 1, 3600}, {"max_connections", c.MaxConnections, 1, 16384}, {"max_requests", c.MaxRequests, 1, 4096}, {"max_workers", c.MaxWorkers, 1, 64}, {"max_upstream", c.MaxUpstream, 1, 32}, {"requests_per_second", c.RequestRate, 1, 100000}, {"ip_requests_per_second", c.IPRate, 1, 10000}, {"ip_burst", c.IPBurst, 1, 10000}, {"upstream_jobs_per_second", c.UpstreamRate, 1, 100}, {"request_timeout_seconds", c.RequestTimeout, 5, 300}} {
		if b.v < b.lo || b.v > b.hi {
			return fmt.Errorf("%s must be between %d and %d", b.name, b.lo, b.hi)
		}
	}
	if c.MaxUpstream > c.MaxWorkers || c.MaxWorkers > c.MaxRequests {
		return errors.New("require max_upstream <= max_workers <= max_requests")
	}
	if c.Data == "" {
		return errors.New("data directory is required")
	}
	if len(c.TrustedProxies) > 64 {
		return errors.New("too many trusted proxies")
	}
	for _, s := range c.TrustedProxies {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Bits() == 0 {
			return fmt.Errorf("invalid trusted proxy CIDR: %s", s)
		}
	}
	if c.CORSOrigin != "" && c.CORSOrigin != "*" {
		u, e := url.Parse(c.CORSOrigin)
		if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("cors_origin must be an HTTP origin")
		}
	}
	return nil
}
func (c ServeConfig) ValidateListener() error {
	if e := c.validate(); e != nil {
		return e
	}
	host, _, e := net.SplitHostPort(c.Listen)
	if e != nil {
		return e
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("set both tls_cert and tls_key")
	}
	a, e := netip.ParseAddr(host)
	if c.TLSCert == "" && !c.AllowPlainHTTP && host != "localhost" && (e != nil || !a.IsLoopback()) {
		return errors.New("non-loopback listener requires TLS, or allow_plain_http behind a TLS proxy")
	}
	return nil
}
func tokenHash(path string) ([32]byte, error) {
	var zero [32]byte
	st, e := os.Lstat(path)
	if e != nil {
		return zero, e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return zero, errors.New("admin token must be a private regular file (0600/0400)")
	}
	f, e := os.Open(path)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	cur, e := f.Stat()
	if e != nil || !os.SameFile(st, cur) {
		return zero, errors.New("admin token changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil {
		return zero, e
	}
	v := strings.TrimSpace(string(b))
	if len(b) > 4096 || len(v) < 32 || strings.IndexFunc(v, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return zero, errors.New("admin token must contain at least 32 printable non-space characters")
	}
	return sha256.Sum256([]byte(v)), nil
}
