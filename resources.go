package uup

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed openapi.json
var contract json.RawMessage

type revisionView struct {
	ID           string `json:"id"`
	Revision     uint32 `json:"revision"`
	Title        string `json:"title"`
	Build        string `json:"build"`
	Architecture string `json:"architecture"`
	DiscoveredAt string `json:"discoveredAt"`
	Href         string `json:"href"`
}
type namedValue struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type variant struct {
	Language namedValue   `json:"language"`
	Editions []namedValue `json:"editions"`
}
type fileView struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	SizeBytes int64   `json:"sizeBytes"`
	SHA256    *string `json:"sha256"`
}
type linkView struct {
	FileID    string  `json:"fileId"`
	URL       string  `json:"url"`
	ExpiresAt *string `json:"expiresAt"`
}
type page[T any] struct {
	Items      []T     `json:"items"`
	Total      int     `json:"total"`
	NextCursor *string `json:"nextCursor"`
}

func (s *Server) root() string { return strings.TrimSuffix(s.cfg.APIPrefix, "/") }
func (s *Server) view(b Build) revisionView {
	id, rs, ok := strings.Cut(b.ID, "_rev.")
	rev := uint64(1)
	if ok {
		rev, _ = strconv.ParseUint(rs, 10, 32)
	}
	return revisionView{id, uint32(rev), b.Title, b.Build, b.Arch, time.Unix(b.Created, 0).UTC().Format(time.RFC3339), fmt.Sprintf("%s/v1/updates/%s/revisions/%d", s.root(), id, rev)}
}
func (s *Server) revisionView(id string, i Info) revisionView {
	return s.view(Build{Title: i.Title, Build: i.Build, Arch: i.Arch, Created: i.Created, ID: id})
}

func pageOf[T any](items []T, a apiRequest, ver string) (page[T], error) {
	result := page[T]{Total: len(items)}
	// The cursor is an offset bound to a specific collection, filter and catalog snapshot.
	digest := sha256.Sum256([]byte(strings.Join([]string{a.operation, a.key, ver, a.Query, a.Architecture, a.Language, a.Edition}, "\x00")))
	stamp := hex.EncodeToString(digest[:16])
	start := 0
	if a.Cursor != "" {
		b, e := base64.RawURLEncoding.DecodeString(a.Cursor)
		if e != nil {
			return result, bad("INVALID_CURSOR")
		}
		tag, pos, ok := strings.Cut(string(b), ":")
		n, e := strconv.ParseUint(pos, 10, 31)
		if !ok || len(tag) != 32 || e != nil {
			return result, bad("INVALID_CURSOR")
		}
		if tag != stamp {
			return result, &apiError{409, "STALE_CURSOR"}
		}
		start = int(n)
		if start >= len(items) {
			return result, bad("INVALID_CURSOR")
		}
	}
	end := min(start+a.Limit, len(items))
	result.Items = items[start:end]
	if end < len(items) {
		next := base64.RawURLEncoding.EncodeToString([]byte(stamp + ":" + strconv.Itoa(end)))
		result.NextCursor = &next
	}
	return result, nil
}
func (s *Server) version(a apiRequest) (string, error) {
	root := s.db.dir
	if a.operation == "listUpdates" || a.operation == "listOptions" {
		return versions(filepath.Join(root, "fileinfo/full"), filepath.Join(root, "fileinfo/metadata"))
	}
	if a.key == "" {
		return "", nil
	}
	full := filepath.Join(root, "fileinfo/full", a.key+".json")
	meta := filepath.Join(root, "fileinfo/metadata", a.key+".json")
	return versions(full, full+".gz", meta, meta+".gz", filepath.Join(root, "packs", a.key+".json.gz"))
}
func (s *Server) fileIndex(ctx context.Context, a apiRequest, ver string) ([]fileView, error) {
	key := strings.Join([]string{"selected", a.key, a.Language, a.Edition, ver}, "\x00")
	// Runs within the bounded handler worker. Leaf metadata loads have their own read slots.
	v, e := s.cache.get(ctx, key, s.indexes, func(work context.Context) (value, error) {
		var groups Packs
		var eds []string
		if a.Language != "" {
			p, e := s.cachedPacks(work, a.key, ver)
			if e != nil {
				return value{}, e
			}
			groups = p
			g, ok := p[a.Language]
			if !ok {
				return value{}, &apiError{404, "VARIANT_NOT_FOUND"}
			}
			if a.Edition != "" {
				if _, ok := g[a.Edition]; !ok || hidden(a.Edition) {
					return value{}, &apiError{404, "VARIANT_NOT_FOUND"}
				}
				eds = []string{a.Edition}
			}
		}
		u, e := s.cachedUpdate(work, a.key, ver)
		if e != nil {
			return value{}, e
		}
		files, _, e := selectFiles(u, groups, a.Language, eds)
		if e != nil {
			return value{}, e
		}
		rows := make([]fileView, 0, len(files))
		size := int64(128)
		for name, f := range files {
			n, e := f.Size.Int64()
			if e != nil {
				return value{}, e
			}
			var strong *string
			if f.SHA256 != "" {
				h := f.SHA256
				strong = &h
			}
			rows = append(rows, fileView{f.SHA1, name, n, strong})
			size += int64(len(name) + len(f.SHA1) + len(f.SHA256) + 128)
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
		return value{data: rows, size: size, until: deadline(s.cfg.MetadataTTL)}, nil
	})
	if e != nil {
		return nil, e
	}
	return v.([]fileView), nil
}
func (s *Server) read(ctx context.Context, a apiRequest, ver string) (any, error) {
	switch a.operation {
	case "discover":
		return object{"version": "v1", "options": s.root() + "/v1/options", "updates": s.root() + "/v1/updates", "openapi": s.root() + "/v1/openapi.json"}, nil
	case "openapi":
		return contract, nil
	case "listOptions":
		return s.db.Options(), nil
	case "listUpdates":
		bs, e := s.cachedBuilds(ctx, true, ver)
		if e != nil {
			return nil, e
		}
		// Page summaries before constructing public URLs.
		matches := make([]Build, 0, len(bs))
		for _, b := range bs {
			if a.Architecture != "" && a.Architecture != b.Arch {
				continue
			}
			if a.Query != "" && !strings.Contains(strings.ToLower(b.Title+" "+b.Build+" "+b.ID), a.Query) {
				continue
			}
			matches = append(matches, b)
		}
		p, e := pageOf(matches, a, ver)
		if e != nil {
			return nil, e
		}
		rows := make([]revisionView, 0, len(p.Items))
		for _, b := range p.Items {
			rows = append(rows, s.view(b))
		}
		return page[revisionView]{rows, p.Total, p.NextCursor}, nil
	}
	info, ok := s.db.summary(a.key)
	if !ok {
		return nil, &apiError{404, "REVISION_NOT_FOUND"}
	}
	switch a.operation {
	case "getRevision":
		rev := s.revisionView(a.key, info)
		return struct {
			revisionView
			Variants      string `json:"variants"`
			Files         string `json:"files"`
			DownloadLinks string `json:"downloadLinks"`
		}{rev, rev.Href + "/variants", rev.Href + "/files", rev.Href + "/download-links"}, nil
	case "listVariants":
		p, e := s.cachedPacks(ctx, a.key, ver)
		if e != nil {
			return nil, e
		}
		rows := []variant{}
		for _, lang := range sortedKeys(p) {
			eds := []namedValue{}
			for _, ed := range sortedKeys(p[lang]) {
				if !hidden(ed) {
					eds = append(eds, namedValue{ed, friendly(ed, editionNames)})
				}
			}
			if len(eds) > 0 {
				rows = append(rows, variant{namedValue{lang, friendly(lang, languageNames)}, eds})
			}
		}
		return object{"items": rows}, nil
	case "listFiles":
		rows, e := s.fileIndex(ctx, a, ver)
		if e != nil {
			return nil, e
		}
		return pageOf(rows, a, ver)
	}
	return nil, &apiError{500, "INTERNAL_ERROR"}
}
func (s *Server) resolve(ctx context.Context, ip netip.Addr, a apiRequest, ver, scope string) (any, time.Time, error) {
	info, ok := s.db.summary(a.key)
	if !ok {
		return nil, time.Time{}, &apiError{404, "REVISION_NOT_FOUND"}
	}
	files, e := s.fileIndex(ctx, a, ver)
	if e != nil {
		return nil, time.Time{}, e
	}
	for _, id := range a.IDs {
		i := sort.Search(len(files), func(i int) bool { return files[i].ID >= id })
		if i == len(files) || files[i].ID != id {
			return nil, time.Time{}, &apiError{404, "FILE_NOT_FOUND"}
		}
	}
	batch, e := s.cachedLocations(ctx, ip, a.key, info, scope, ver)
	if e != nil {
		return nil, time.Time{}, e
	}
	rows := make([]linkView, 0, len(a.IDs))
	now := time.Now().Unix()
	for _, id := range a.IDs {
		l, ok := batch.items[id]
		if !ok || l.Expire != 0 && l.Expire <= now {
			return nil, time.Time{}, upstream("DELIVERY_LINK_UNAVAILABLE")
		}
		var expires *string
		if l.Expire != 0 {
			iso := time.Unix(l.Expire, 0).UTC().Format(time.RFC3339)
			expires = &iso
		}
		rows = append(rows, linkView{id, l.URL, expires})
	}
	return object{"items": rows}, batch.until, nil
}
func (s *Server) syncCatalog(ctx context.Context, ip netip.Addr, p Profile) (any, error) {
	if e := s.upstreamAdmission(ip); e != nil {
		return nil, e
	}
	found, e := s.wu.Scan(ctx, p)
	if e != nil {
		s.recordPause(e)
		return nil, e
	}
	rows := make([]revisionView, 0, len(found))
	created := 0
	for _, k := range sortedKeys(found) {
		u := found[k]
		saved, e := s.db.Save(k, u)
		if e != nil {
			return nil, e
		}
		if saved {
			created++
		}
		info, _ := s.db.summary(k)
		rows = append(rows, s.revisionView(k, info))
	}
	return object{"items": rows, "added": created, "completedAt": time.Now().UTC().Format(time.RFC3339)}, nil
}
func (s *Server) answer(ctx context.Context, r *http.Request, a apiRequest) (reply, error) {
	ver, e := s.version(a)
	if e != nil {
		return reply{}, e
	}
	scope := ""
	if a.access != catalogRead {
		if s.wu == nil {
			return reply{}, &apiError{503, "UPSTREAM_NOT_CONFIGURED"}
		}
		if s.wu.ticketFile != "" {
			ticket, e := s.wu.ticket()
			if e != nil {
				return reply{}, &apiError{503, "WU_TICKET_FILE_ERROR"}
			}
			ctx = context.WithValue(ctx, ticketSnapshot{}, ticket)
			scope = fmt.Sprintf("%x", sha256.Sum256([]byte(ticket)))
		}
		if a.access == delivery && s.wu.LocationsDir != "" {
			v, e := versions(filepath.Join(s.wu.LocationsDir, a.key+".xml"))
			if e != nil {
				return reply{}, e
			}
			scope += ":" + v
		}
	}
	key, _ := json.Marshal([]any{a.operation, a.key, a.filters, a.IDs, a.Profile, ver, scope})
	slots := s.workers
	if a.access == administration {
		slots = s.online
	}
	ip := s.clientIP(r)
	v, e := s.cache.get(ctx, "http:"+string(key), slots, func(work context.Context) (value, error) {
		if a.operation != "discover" && a.operation != "openapi" {
			if e := s.db.refresh(); e != nil {
				return value{}, e
			}
		}
		var body any
		var until time.Time
		var err error
		switch a.access {
		case catalogRead:
			body, err = s.read(work, a, ver)
			until = deadline(s.cfg.MetadataTTL)
		case delivery:
			body, until, err = s.resolve(work, ip, a, ver, scope)
		case administration:
			body, err = s.syncCatalog(work, ip, a.Profile) /* coalesce in flight; never replay a completed write */
		}
		if err != nil {
			return value{}, err
		}
		out, e := encode(body, a.access == catalogRead, until)
		if e != nil {
			return value{}, e
		}
		return value{data: out, size: int64(cap(out.body)), until: until}, nil
	})
	if e != nil {
		return reply{}, e
	}
	return v.(reply), nil
}
