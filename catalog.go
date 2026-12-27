// Package uup serves UUP update metadata and resolves delivery links with Microsoft.
package uup

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const maxMetadata = 64 << 20

// object is used only for HTTP representations, not for on-disk metadata.
type object = map[string]any
type apiError struct {
	Status int
	Code   string
}

func (e *apiError) Error() string { return e.Code }
func bad(code string) error       { return &apiError{400, code} }
func upstream(code string) error {
	if code == "WU_REQUEST_TIMED_OUT" {
		return &apiError{504, code}
	}
	return &apiError{502, code}
}

var idRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(_rev\.[1-9][0-9]{0,9})?$`)
var sha1RE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var langRE = regexp.MustCompile(`^[a-z]{2,3}(-[a-z0-9]{2,8}){1,3}$`)
var editionRE = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_-]{0,95}$`)

func validID(s string) bool {
	if !idRE.MatchString(s) {
		return false
	}
	if _, rev, ok := strings.Cut(s, "_rev."); ok {
		n, e := strconv.ParseUint(rev, 10, 32)
		return e == nil && n > 1
	}
	return true
}
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var errMetadataSize = errors.New("metadata exceeds size limit")

func limited(r io.Reader) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r, maxMetadata+1))
	if len(b) > maxMetadata {
		return nil, errMetadataSize
	}
	return b, e
}
func readJSON(path string, v any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, e := gzip.NewReader(f)
		if e != nil {
			return e
		}
		defer z.Close()
		r = z
	}
	b, e := limited(r)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func atomicJSON(path string, v any) error {
	return atomicWrite(path, func(f *os.File) error { return json.NewEncoder(f).Encode(v) })
}
func atomicWrite(path string, write func(*os.File) error) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".pending-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = write(f); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type File struct {
	Name   string      `json:"name"`
	Size   json.Number `json:"size"`
	SHA256 string      `json:"sha256,omitempty"`
}
type Info struct {
	Title         string      `json:"title"`
	Arch          string      `json:"arch"`
	Build         string      `json:"build"`
	Created       int64       `json:"created"`
	Ring          string      `json:"ring,omitempty"`
	Flight        string      `json:"flight,omitempty"`
	Branch        string      `json:"branch,omitempty"`
	FetchArch     string      `json:"fetchArch,omitempty"`
	CheckBuild    string      `json:"checkBuild,omitempty"`
	SKU           json.Number `json:"sku,omitempty"`
	ReleaseType   string      `json:"releasetype,omitempty"`
	Flags         []string    `json:"flags,omitempty"`
	TargetRelease json.Number `json:"targetRelease,omitempty"`
	UpgradeTo     string      `json:"upgradeTo,omitempty"`
	SHA256Ready   bool        `json:"sha256ready,omitempty"`
}
type Update struct {
	Info
	Files map[string]File `json:"files"`
}
type Build struct {
	Title   string `json:"title"`
	Build   string `json:"build"`
	Arch    string `json:"arch"`
	Created int64  `json:"created"`
	ID      string `json:"uuid"`
}

func (u *Update) validate() error {
	if u.Title == "" || u.Build == "" || u.Arch == "" || len(u.Files) == 0 {
		return errors.New("missing update metadata or files")
	}
	for sha, f := range u.Files {
		if !sha1RE.MatchString(sha) || f.SHA256 != "" && !sha256RE.MatchString(f.SHA256) || f.Name == "" || len(f.Name) > 1024 || strings.ContainsAny(f.Name, "\x00\r\n") {
			return errors.New("invalid UUP file identity")
		}
		if _, err := strconv.ParseUint(f.Size.String(), 10, 63); err != nil {
			return errors.New("invalid UUP file size")
		}
	}
	return nil
}

type Store struct {
	dir          string
	mu           sync.RWMutex
	stamp        string
	infoVersions map[string]string
	infos        map[string]Info
	builds       map[string]Build
	paths        map[string]string
}

func OpenStore(dir string) (*Store, error) {
	s := &Store{dir: dir, builds: map[string]Build{}, paths: map[string]string{}}
	for _, part := range []string{"fileinfo/full", "fileinfo/metadata", "packs"} {
		if err := os.MkdirAll(filepath.Join(dir, part), 0700); err != nil {
			return nil, err
		}
	}
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *Store) refresh() error {
	full := filepath.Join(s.dir, "fileinfo/full")
	s.mu.Lock()
	defer s.mu.Unlock()
	stamp, e := versions(full, filepath.Join(s.dir, "fileinfo/metadata"))
	if e != nil {
		return e
	}
	if stamp == s.stamp {
		return nil
	}
	infoVersions := map[string]string{}
	infos := map[string]Info{}
	paths := map[string]string{}
	builds := map[string]Build{}
	items, e := os.ReadDir(full)
	if e != nil {
		return e
	}
	for _, item := range items {
		name := item.Name()
		if !item.Type().IsRegular() {
			continue
		}
		base := strings.TrimSuffix(name, ".gz")
		if !strings.HasSuffix(base, ".json") {
			continue
		}
		id := strings.TrimSuffix(base, ".json")
		if !validID(id) {
			continue
		}
		if _, ok := paths[id]; ok {
			return fmt.Errorf("duplicate fileinfo: %s", id)
		}
		path := filepath.Join(full, name)
		paths[id] = path
		meta := filepath.Join(s.dir, "fileinfo/metadata", name)
		v, e := versions(path, meta)
		if e != nil {
			return e
		}
		infoVersions[id] = v
		if s.paths[id] == path && s.infoVersions[id] == v {
			builds[id] = s.builds[id]
			infos[id] = s.infos[id]
			continue
		}
		var info Info
		e = readJSON(meta, &info)
		if errors.Is(e, os.ErrNotExist) {
			e = readJSON(path, &info)
		}
		if e != nil {
			return fmt.Errorf("%s: %w", name, e)
		}
		infos[id] = info
		builds[id] = Build{info.Title, info.Build, info.Arch, info.Created, id}
	}
	s.paths, s.builds, s.infos, s.infoVersions, s.stamp = paths, builds, infos, infoVersions, stamp
	return nil
}
func (s *Store) index(id string, i Info, path string) {
	s.paths[id] = path
	s.infos[id] = i
	s.builds[id] = Build{i.Title, i.Build, i.Arch, i.Created, id}
}
func (s *Store) summary(id string) (Info, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.infos[id]
	return v, ok
}
func (s *Store) Get(id string) (*Update, error) {
	if id == "" {
		return nil, bad("UNSPECIFIED_UPDATE")
	}
	id = strings.ToLower(id)
	if !validID(id) {
		return nil, bad("INCORRECT_ID")
	}
	s.mu.RLock()
	path := s.paths[id]
	s.mu.RUnlock()
	if path == "" {
		return nil, bad("UPDATE_INFORMATION_NOT_EXISTS")
	}
	var u Update
	if err := readJSON(path, &u); err != nil {
		return nil, err
	}
	if err := u.validate(); err != nil {
		return nil, err
	}
	return &u, nil
}
func (s *Store) Save(id string, u *Update) (bool, error) {
	if !validID(id) {
		return false, bad("INCORRECT_ID")
	}
	if err := u.validate(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.paths[id]; old != "" {
		var existing Update
		if err := readJSON(old, &existing); err != nil {
			return false, err
		}
		a, _ := json.Marshal(existing.Files)
		b, _ := json.Marshal(u.Files)
		if !bytes.Equal(a, b) {
			return false, errors.New("same revision has different files")
		}
		return false, nil
	}
	path := filepath.Join(s.dir, "fileinfo/full", id+".json")
	if err := atomicJSON(path, u); err != nil {
		return false, err
	}
	s.index(id, u.Info, path)
	return true, atomicJSON(filepath.Join(s.dir, "fileinfo/metadata", id+".json"), u.Info)
}
func buildParts(s string) []int64 {
	var p []int64
	for _, v := range strings.Split(s, ".") {
		n, _ := strconv.ParseInt(v, 10, 64)
		p = append(p, n)
	}
	return p
}
func newer(a, b string) bool {
	x, y := buildParts(a), buildParts(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return len(x) > len(y)
}
func (s *Store) Builds(date bool) []Build {
	s.mu.RLock()
	out := make([]Build, 0, len(s.builds))
	for _, b := range s.builds {
		out = append(out, b)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if date && a.Created != b.Created {
			return a.Created > b.Created
		}
		low := func(t string) bool {
			return strings.Contains(t, "Update Stack Package") || strings.Contains(t, ".NET Framework") || strings.Contains(t, "OOBE")
		}
		if low(a.Title) != low(b.Title) {
			return !low(a.Title)
		}
		if a.Build != b.Build {
			if newer(a.Build, b.Build) {
				return true
			}
			if newer(b.Build, a.Build) {
				return false
			}
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.ID < b.ID
	})
	return out
}
