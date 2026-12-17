package uup

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBuildCatalogOptions(t *testing.T) {
	infos := map[string]Info{
		"11111111-1111-1111-1111-111111111111": {
			Title: "Windows 11, version 24H2 (26100.9457) arm64",
			Arch:  "arm64",
			Build: "26100.9457",
			Ring:  "RETAIL",
		},
		"22222222-2222-2222-2222-222222222222": {
			Title: "Windows 11, version 25H2 (26200.5001) amd64",
			Arch:  "amd64",
			Build: "26200.5001",
			Ring:  "RP",
		},
		"33333333-3333-3333-3333-333333333333": {
			Title: "Windows Server 2025 (26100.2033) amd64",
			Arch:  "amd64",
			Build: "26100.2033",
			Ring:  "RETAIL",
		},
		"44444444-4444-4444-4444-444444444444": {
			Title: "Windows 11 Insider Preview 27842.1000 (rs_prerelease) arm64",
			Arch:  "arm64",
			Build: "27842.1000",
			Ring:  "CANARY",
		},
	}

	opts := buildCatalogOptions(infos)
	if len(opts.Families) != 2 {
		t.Fatalf("expected 2 families, got %d: %+v", len(opts.Families), opts.Families)
	}
	if opts.Families[0].ID != "windows11" || len(opts.Families[0].Versions) != 3 {
		t.Fatalf("unexpected windows11 family: %+v", opts.Families[0])
	}
	if opts.Families[0].Versions[0].ID != "25h2" || opts.Families[0].Versions[1].ID != "24h2" || opts.Families[0].Versions[2].ID != "canary-27842" {
		t.Fatalf("expected stable versions before canary, got: %+v", opts.Families[0].Versions)
	}
	if opts.Families[1].ID != "windows-server" || opts.Families[1].Versions[0].Query != "Windows Server 2025" {
		t.Fatalf("unexpected server family: %+v", opts.Families[1])
	}
	if len(opts.Channels) != 3 {
		t.Fatalf("expected 3 channels, got %d: %+v", len(opts.Channels), opts.Channels)
	}
	if opts.Channels[0].ID != "retail" || len(opts.Channels[0].Architectures) != 2 {
		t.Fatalf("unexpected retail channel: %+v", opts.Channels[0])
	}
	if opts.Channels[0].LatestBuilds["arm64"] != "26100.9457" {
		t.Fatalf("unexpected retail arm64 latestBuild: %+v", opts.Channels[0].LatestBuilds)
	}
	if len(opts.Architectures) != 2 || opts.Architectures[0] != "arm64" || opts.Architectures[1] != "amd64" {
		t.Fatalf("unexpected architectures: %+v", opts.Architectures)
	}
}

func TestListOptionsRoute(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	u := &Update{
		Info: Info{
			Title:   "Windows 11, version 24H2 (26100.9457) arm64",
			Arch:    "arm64",
			Build:   "26100.9457",
			Created: 1700000000,
			Ring:    "RETAIL",
		},
		Files: map[string]File{
			"0123456789abcdef0123456789abcdef01234567": {
				Name: "test.esd",
				Size: json.Number("1024"),
			},
		},
	}
	if _, err := db.Save("11111111-1111-1111-1111-111111111111", u); err != nil {
		t.Fatalf("Save: %v", err)
	}

	srv := NewServer(db, nil, "*")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/options", nil)
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/options status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got catalogOptions
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got.Families) != 1 || got.Families[0].ID != "windows11" {
		t.Fatalf("unexpected families: %+v", got.Families)
	}
	if len(got.Channels) != 1 || got.Channels[0].ID != "retail" {
		t.Fatalf("unexpected channels: %+v", got.Channels)
	}
	if !json.Valid(contract) {
		t.Fatalf("openapi.json is not valid JSON")
	}
}
