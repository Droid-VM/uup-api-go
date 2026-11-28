package uup

import (
	"container/list"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

func busy() error { return &apiError{429, "USER_RATE_LIMITED"} }

type bucket struct {
	at     time.Time
	tokens float64
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.at).Seconds()*rate)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type visitor struct {
	addr netip.Addr
	b    bucket
}
type ipLimit struct {
	mu          sync.Mutex
	recent      list.List
	byIP        map[netip.Addr]*list.Element
	rate, burst float64
}

func newIPLimit(rate, burst float64) *ipLimit {
	return &ipLimit{byIP: map[netip.Addr]*list.Element{}, rate: rate, burst: burst}
}
func (l *ipLimit) allow(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	e := l.byIP[ip]
	if e == nil {
		if len(l.byIP) >= 8192 {
			old := l.recent.Back()
			v := old.Value.(*visitor)
			if now.Sub(v.b.at) < max(time.Minute, time.Duration(l.burst/l.rate*float64(time.Second))) {
				return false
			}
			delete(l.byIP, v.addr)
			l.recent.Remove(old)
		}
		e = l.recent.PushFront(&visitor{addr: ip})
		l.byIP[ip] = e
	} else {
		l.recent.MoveToFront(e)
	}
	return e.Value.(*visitor).b.take(now, l.rate, l.burst)
}
func (s *Server) trusted(ip netip.Addr) bool {
	for _, p := range s.trust {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func peerIP(addr string) netip.Addr {
	host, _, e := net.SplitHostPort(addr)
	if e != nil {
		host = addr
	}
	peer, _ := netip.ParseAddr(host)
	return peer.Unmap()
}
func (s *Server) clientIP(r *http.Request) netip.Addr {
	peer := peerIP(r.RemoteAddr)
	ip := peer
	if s.trusted(peer) {
		h := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
		if len(h) > 0 && len(h) <= 1024 {
			chain := strings.Split(h, ",")
			if len(chain) <= 16 {
				for i := len(chain) - 1; i >= 0 && s.trusted(ip); i-- {
					a, e := netip.ParseAddr(strings.TrimSpace(chain[i]))
					if e != nil || a.Zone() != "" {
						ip = peer
						break
					}
					ip = a.Unmap()
				}
			}
		}
	}
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().Addr()
	}
	return ip
}
func (s *Server) authorized(r *http.Request) bool {
	if !s.hasToken {
		return false
	}
	scheme, v, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(v) > 4096 {
		return false
	}
	h := sha256.Sum256([]byte(v))
	return subtle.ConstantTimeCompare(h[:], s.admin[:]) == 1
}

// Honor Microsoft's Retry-After across keys instead of letting other cache misses immediately retry.
type cooldown struct{ until time.Time }

func (e *cooldown) Error() string { return "WU_RATE_LIMITED" }
func (e *cooldown) Unwrap() error { return &apiError{429, "WU_RATE_LIMITED"} }
func ratePause(raw string) *cooldown {
	now := time.Now()
	d := 10 * time.Second
	if n, e := strconv.ParseUint(raw, 10, 64); e == nil {
		d = time.Duration(min(n, 86400)) * time.Second
	} else if until, e := http.ParseTime(raw); e == nil {
		d = until.Sub(now)
	}
	return &cooldown{now.Add(max(time.Second, min(d, 24*time.Hour)))}
}
func (s *Server) recordPause(err error) {
	var c *cooldown
	if !errors.As(err, &c) {
		return
	}
	s.gate.Lock()
	if c.until.After(s.pauseUntil) {
		s.pauseUntil = c.until
	}
	s.gate.Unlock()
}
func (s *Server) upstreamAdmission(ip netip.Addr) error {
	s.gate.Lock()
	defer s.gate.Unlock()
	if time.Now().Before(s.pauseUntil) {
		return &cooldown{s.pauseUntil}
	}
	if !s.originIPs.allow(ip) || !s.originBucket.take(time.Now(), float64(s.cfg.UpstreamRate), float64(s.cfg.MaxUpstream)) {
		return busy()
	}
	return nil
}
