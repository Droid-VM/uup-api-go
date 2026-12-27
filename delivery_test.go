package uup

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testUpdate = "11111111-2222-3333-4444-555555555555"

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func soapReply(method, inner string) *http.Response {
	body := `<s:Envelope xmlns:s="` + soapNS + `"><s:Body><` + method + `Response xmlns="` + service + `"><` + method + `Result>` + inner +
		`</` + method + `Result></` + method + `Response></s:Body></s:Envelope>`
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

// linkReply answers GetExtendedUpdateInfo2: every file with a ten minute link, except the last, which has no expiry.
func linkReply(ids []string) *http.Response {
	var b strings.Builder
	for i, id := range ids {
		raw, _ := hex.DecodeString(id)
		u := "http://dl.delivery.mp.microsoft.com/filestreamingservice/files/" + testUpdate
		if i < len(ids)-1 {
			u += fmt.Sprintf("?P1=%d", time.Now().Add(10*time.Minute).Unix())
		}
		b.WriteString("<FileLocation>" + tag("FileDigest", base64.StdEncoding.EncodeToString(raw)) + tag("Url", u) + "</FileLocation>")
	}
	return soapReply("GetExtendedUpdateInfo2", "<FileLocations>"+b.String()+"</FileLocations>")
}

func deliveryServer(t *testing.T, info Info, ids []string, up roundTrip) *Server {
	t.Helper()
	db, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]File{}
	for i, id := range ids {
		files[id] = File{Name: fmt.Sprintf("file%d.cab", i), Size: "1", SHA256: strings.Repeat("ab", 32)}
	}
	if _, err = db.Save(testUpdate, &Update{Info: info, Files: files}); err != nil {
		t.Fatal(err)
	}
	c, err := NewClient("")
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = up
	cfg := DefaultConfig()
	cfg.MaxUpstream, cfg.MaxWorkers = 1, 2
	s, err := NewConfiguredServer(db, c, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func askLinks(ctx context.Context, s *Server, id string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/updates/"+testUpdate+"/revisions/1/download-links", strings.NewReader(`{"fileIds":["`+id+`"]}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestLinksUntil(t *testing.T) {
	now := time.Unix(1800000000, 0)
	at := func(d time.Duration) location { return location{Expire: now.Add(d).Unix()} }
	for _, c := range []struct {
		name string
		m    map[string]location
		want time.Duration
	}{
		{"no expiry", map[string]location{"a": {}}, 30 * time.Minute},
		{"no expiry does not limit the rest", map[string]location{"a": {}, "b": at(10 * time.Minute)}, 5 * time.Minute},
		{"earliest wins", map[string]location{"a": at(10 * time.Hour), "b": at(10 * time.Minute)}, 5 * time.Minute},
		{"ttl caps long links", map[string]location{"a": at(10 * time.Hour)}, 30 * time.Minute},
		{"expired link", map[string]location{"a": at(-time.Hour), "b": at(10 * time.Hour)}, 30 * time.Second},
	} {
		if got := linksUntil(c.m, now, 30*time.Minute).Sub(now); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestExpiredEntriesGoFirst(t *testing.T) {
	m := newMemo(3000, time.Minute)
	put := func(key string, ttl time.Duration) {
		if _, err := m.get(context.Background(), key, nil, func(context.Context) (value, error) {
			return value{data: key, size: 700, until: time.Now().Add(ttl)}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("links", time.Minute)
	put("old list", 20*time.Millisecond)
	put("list", time.Minute)
	time.Sleep(30 * time.Millisecond)
	put("new list", time.Minute) // needs room: the expired list goes, not the older links
	if m.entries["links"] == nil || m.entries["list"] == nil || m.entries["new list"] == nil || m.entries["old list"] != nil {
		t.Fatalf("kept %v", sortedKeys(m.entries))
	}
}

func TestLinksCachedAndKept(t *testing.T) {
	ids := []string{strings.Repeat("0a", 20), strings.Repeat("0b", 20), strings.Repeat("0c", 20)}
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	s := deliveryServer(t, Info{Title: "x", Arch: "arm64", Build: "26200.1"}, ids, func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return linkReply(ids), nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	// The only client gives up while Microsoft is still answering.
	ctx, giveUp := context.WithCancel(context.Background())
	left := make(chan struct{})
	go func() { askLinks(ctx, s, ids[0]); close(left) }()
	<-started
	giveUp()
	<-left
	close(release)
	for _, id := range ids {
		if w := askLinks(context.Background(), s, id); w.Code != 200 || !strings.Contains(w.Body.String(), id) {
			t.Fatalf("%s: %d %s", id, w.Code, w.Body)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("asked Microsoft %d times for one revision", n)
	}
}

func TestLinksDuringSync(t *testing.T) {
	ids := []string{strings.Repeat("0a", 20)}
	scanning := make(chan struct{})
	s := deliveryServer(t, Info{Title: "x", Arch: "arm64", Build: "26200.1"}, ids, func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "<GetExtendedUpdateInfo2 ") {
			return linkReply(ids), nil
		}
		close(scanning)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, _, err := s.syncProfileBackground(ctx, Profile{Arch: "arm64", Ring: "RETAIL", Build: "10.0.26200.1"}); err == nil {
			t.Error("the stopped scan reported no error")
		}
	}()
	<-scanning
	if w := askLinks(context.Background(), s, ids[0]); w.Code != 200 {
		t.Errorf("links refused during a sync: %d %s", w.Code, w.Body)
	}
	stop()
	<-done
}

func TestUpgradeTarget(t *testing.T) {
	target := SyncTarget{Architecture: "arm64", ClientBuild: "10.0.22631.6199", UpgradeTo: "25H2"}
	p, err := target.toProfile()
	if err != nil {
		t.Fatal(err)
	}
	const want = "&UpgEx_GE24H2=Green&GStatus_GE24H2=2&TargetReleaseVersion=25H2&TargetProductVersion=Windows 11"
	if !strings.HasSuffix(p.attrs(), want) {
		t.Fatalf("scan attributes: %s", p.attrs())
	}
	r := records{"1": {id: testUpdate, rev: "1", title: "Windows 11, version 25H2", version: "10.0.26200.10251",
		files: map[string]File{strings.Repeat("0a", 20): {Name: "a.cab", Size: "1"}}}}
	found, err := r.build(p)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{strings.Repeat("0a", 20)}
	var asked string
	s := deliveryServer(t, found[testUpdate].Info, ids, func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		asked = string(b)
		return linkReply(ids), nil
	})
	if w := askLinks(context.Background(), s, ids[0]); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(asked, esc(want)) {
		t.Fatalf("links asked without the upgrade attributes: %s", asked)
	}
	for _, bad := range []SyncTarget{
		{Architecture: "arm64", ClientBuild: "10.0.22631.1", UpgradeTo: "25H2&x=1"},
		{Architecture: "arm64", ClientBuild: "10.0.22631.1", Channel: "dev", UpgradeTo: "25H2"},
	} {
		if _, err := bad.toProfile(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
