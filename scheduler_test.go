package uup

import "testing"

func TestDefaultSyncTargetsValid(t *testing.T) {
	targets := DefaultSyncTargets()
	if len(targets) < 10 {
		t.Fatalf("expected at least 10 default sync targets, got %d", len(targets))
	}
	hasServer := false
	hasWin10 := false
	hasArm64 := false
	hasAmd64 := false
	for i, target := range targets {
		p, err := target.toProfile()
		if err != nil {
			t.Fatalf("DefaultSyncTargets()[%d] (%+v) invalid: %v", i, target, err)
		}
		if p.SKU == 7 {
			hasServer = true
		}
		if p.Branch == "vb_release" {
			hasWin10 = true
		}
		if p.Arch == "arm64" {
			hasArm64 = true
		}
		if p.Arch == "amd64" {
			hasAmd64 = true
		}
	}
	if !hasServer || !hasWin10 || !hasArm64 || !hasAmd64 {
		t.Fatalf("default targets missing coverage: server=%v win10=%v arm64=%v amd64=%v",
			hasServer, hasWin10, hasArm64, hasAmd64)
	}
}

func TestConfigSyncValidation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SyncIntervalSeconds = 21600
	if err := cfg.validate(); err != nil {
		t.Fatalf("expected valid sync config, got %v", err)
	}

	badInterval := DefaultConfig()
	badInterval.SyncIntervalSeconds = 30
	if err := badInterval.validate(); err == nil {
		t.Fatalf("expected error for sync_interval_seconds < 60")
	}

	badTarget := DefaultConfig()
	badTarget.SyncIntervalSeconds = 3600
	badTarget.SyncTargets = []SyncTarget{{Architecture: "mips", ClientBuild: "10.0.26100.1"}}
	if err := badTarget.validate(); err == nil {
		t.Fatalf("expected error for invalid sync target architecture")
	}
}
