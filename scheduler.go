package uup

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

var channelRings = map[string]string{
	"":                "RETAIL",
	"retail":          "RETAIL",
	"release-preview": "RP",
	"beta":            "WIS",
	"dev":             "WIF",
	"canary":          "CANARY",
}

func intPtr(v int) *int { return &v }

// DefaultSyncTargets returns a curated set of Windows 11, Windows 10, and
// Windows Server scan profiles across arm64 and amd64 when sync_targets is omitted.
func DefaultSyncTargets() []SyncTarget {
	return []SyncTarget{
		// Windows 11 24H2 / 25H2 Retail
		{Architecture: "arm64", ClientBuild: "10.0.26100.1", Channel: "retail"},
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "retail"},
		// Windows 11 23H2 Retail
		{Architecture: "arm64", ClientBuild: "10.0.22621.1", Channel: "retail"},
		{Architecture: "amd64", ClientBuild: "10.0.22621.1", Channel: "retail"},
		// Windows 11 Insider channels (Release Preview, Beta, Dev, Canary)
		{Architecture: "arm64", ClientBuild: "10.0.26100.1", Channel: "release-preview"},
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "release-preview"},
		{Architecture: "arm64", ClientBuild: "10.0.26100.1", Channel: "beta"},
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "beta"},
		{Architecture: "arm64", ClientBuild: "10.0.26100.1", Channel: "dev"},
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "dev"},
		{Architecture: "arm64", ClientBuild: "10.0.26100.1", Channel: "canary"},
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "canary"},
		// Windows 10 22H2 Retail
		{Architecture: "amd64", ClientBuild: "10.0.19041.1", Channel: "retail"},
		{Architecture: "arm64", ClientBuild: "10.0.19041.1", Channel: "retail"},
		// Windows Server 2025 & 2022 Retail (SKU 7 = Server Standard)
		{Architecture: "amd64", ClientBuild: "10.0.26100.1", Channel: "retail", SKU: intPtr(7)},
		{Architecture: "amd64", ClientBuild: "10.0.20348.1", Channel: "retail", SKU: intPtr(7)},
	}
}

func (t SyncTarget) toProfile() (Profile, error) {
	if !architecture(t.Architecture) {
		return Profile{}, bad("INVALID_ARCHITECTURE")
	}
	if !strings.HasPrefix(t.ClientBuild, "10.0.") || strings.Count(t.ClientBuild, ".") != 3 {
		return Profile{}, bad("INVALID_CLIENT_BUILD")
	}
	ring, ok := channelRings[strings.ToLower(strings.TrimSpace(t.Channel))]
	if !ok {
		return Profile{}, bad("INVALID_CHANNEL")
	}
	values := url.Values{
		"arch":  {t.Architecture},
		"build": {t.ClientBuild},
		"ring":  {ring},
	}
	if t.SKU != nil {
		values.Set("sku", strconv.Itoa(*t.SKU))
	}
	p, err := ParseProfile(values, "")
	if err != nil {
		return Profile{}, err
	}
	if p.Build != t.ClientBuild {
		return Profile{}, bad("INVALID_CLIENT_BUILD")
	}
	return p, nil
}

// StartBackgroundSync starts an in-process periodic catalog sync goroutine when
// sync_interval_seconds > 0 and an upstream Windows Update client is configured.
func (s *Server) StartBackgroundSync(ctx context.Context) {
	if s.cfg.SyncIntervalSeconds <= 0 || s.wu == nil {
		return
	}
	targets := s.cfg.SyncTargets
	if len(targets) == 0 {
		targets = DefaultSyncTargets()
	}
	profiles := make([]Profile, 0, len(targets))
	for _, t := range targets {
		p, err := t.toProfile()
		if err != nil {
			fmt.Fprintf(os.Stderr, "uup-api: skipping invalid sync target %+v: %v\n", t, err)
			continue
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return
	}
	interval := time.Duration(s.cfg.SyncIntervalSeconds) * time.Second
	fmt.Fprintf(os.Stderr, "UUP API background sync enabled: %d profiles every %s\n", len(profiles), interval)
	go func() {
		// Short initial delay so HTTP serving starts immediately.
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		s.runBackgroundSyncPass(ctx, profiles)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runBackgroundSyncPass(ctx, profiles)
			}
		}
	}()
}

func (s *Server) runBackgroundSyncPass(ctx context.Context, profiles []Profile) {
	start := time.Now()
	totalAdded := 0
	totalSeen := 0
	failures := 0
	for i, p := range profiles {
		if ctx.Err() != nil {
			return
		}
		if i > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
		added, seen, err := s.syncProfileBackground(ctx, p)
		if err != nil {
			failures++
			fmt.Fprintf(os.Stderr, "uup-api: sync %s %s %s sku=%d failed: %v\n",
				p.Arch, p.Build, p.Ring, p.SKU, err)
			continue
		}
		totalAdded += added
		totalSeen += seen
		if added > 0 {
			fmt.Fprintf(os.Stderr, "uup-api: sync %s %s %s sku=%d -> +%d new (%d total)\n",
				p.Arch, p.Build, p.Ring, p.SKU, added, seen)
		}
	}
	fmt.Fprintf(os.Stderr, "uup-api: background sync pass finished in %s (added=%d, seen=%d, failures=%d)\n",
		time.Since(start).Round(time.Millisecond), totalAdded, totalSeen, failures)
}

func (s *Server) syncProfileBackground(ctx context.Context, p Profile) (added, seen int, err error) {
	select {
	case s.online <- struct{}{}:
		defer func() { <-s.online }()
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	}
	timeout := time.Duration(s.cfg.RequestTimeout) * time.Second
	if timeout < 240*time.Second {
		timeout = 240 * time.Second
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	found, err := s.wu.Scan(scanCtx, p)
	if err != nil {
		s.recordPause(err)
		return 0, 0, err
	}
	for _, k := range sortedKeys(found) {
		saved, saveErr := s.db.Save(k, found[k])
		if saveErr != nil {
			return added, seen, saveErr
		}
		if saved {
			added++
		}
		seen++
	}
	return added, seen, nil
}
