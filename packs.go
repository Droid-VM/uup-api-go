package uup

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Packs is the format of the upstream packs/<update>.json.gz index.
type Packs map[string]map[string][]string

// PHP may encode sparse numeric arrays as objects rather than arrays.
func (p *Packs) UnmarshalJSON(raw []byte) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
		*p = Packs{}
		return nil
	}
	var input map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &input); err != nil {
		return err
	}
	out := Packs{}
	for lang, eds := range input {
		out[lang] = map[string][]string{}
		for ed, b := range eds {
			var list []string
			if err := json.Unmarshal(b, &list); err != nil {
				var indexed map[int]string
				if err = json.Unmarshal(b, &indexed); err != nil {
					return err
				}
				for k, v := range indexed {
					if k < 0 {
						return errors.New("invalid pack index")
					}
					list = append(list, v)
				}
			}
			for _, v := range list {
				if v == "" {
					return errors.New("empty pack member")
				}
			}
			out[lang][ed] = list
		}
	}
	*p = out
	return nil
}
func (s *Store) Packs(id string) (Packs, error) {
	if !validID(id) {
		return nil, bad("INCORRECT_ID")
	}
	var p Packs
	e := readJSON(filepath.Join(s.dir, "packs", id+".json.gz"), &p)
	if errors.Is(e, os.ErrNotExist) {
		return Packs{}, nil
	}
	return p, e
}
func friendly(name string, names map[string]string) string {
	if s := names[name]; s != "" {
		return s
	}
	return name
}
func hidden(e string) bool { return e == "LXP" || e == "FOD" }
func appx(p Packs) bool    { _, ok := p["neutral"]["APP"]; return ok }
func groupNames(p Packs, lang string) ([]string, map[string]string) {
	list := []string{}
	labels := map[string]string{}
	if lang != "" {
		for _, ed := range sortedKeys(p[lang]) {
			if !hidden(ed) {
				list = append(list, ed)
				labels[ed] = friendly(ed, editionNames)
			}
		}
	} else {
		for _, l := range sortedKeys(p) {
			for ed := range p[l] {
				if !hidden(ed) {
					list = append(list, l)
					labels[l] = friendly(l, languageNames)
					break
				}
			}
		}
	}
	return list, labels
}

type item struct {
	File
	SHA1 string
}

var oldDelta = regexp.MustCompile(`_[0-9]\.psf$`)
var wcosPrefix = regexp.MustCompile(`(?i)^appx_(messaging_desktop|[^_]+)_`)
var retailPrefix = regexp.MustCompile(`(?i)^retail_(.{3,5})_fre_`)
var holoPrefix = regexp.MustCompile(`(?i)^appx_(Cortana_WCOS|FeedbackHub_WCOS|HEVCExtension_HoloLens|MixedRealityViewer_arm64|MoviesTV_HoloLens|Outlook_WindowsTeam|WinStore_HoloLens)_`)

var legacyNames = strings.NewReplacer("cabs_", "", "metadataesd_", "")
var packageNames = strings.NewReplacer("prss_signed_appx_", "", "~31bf3856ad364e35", "", "~~.", ".", "~.", ".", "~", "-")

func (u *Update) clean(s string) string {
	if !u.SHA256Ready {
		if sku := u.SKU.String(); sku == "189" || sku == "135" {
			if sku == "135" {
				s = holoPrefix.ReplaceAllString(s, "appx/${1}/")
			}
			s = wcosPrefix.ReplaceAllString(s, "appx/${1}/")
			return strings.ToLower(retailPrefix.ReplaceAllString(s, "retail/${1}/fre/"))
		}
		s = strings.ToLower(s)
		s = legacyNames.Replace(s)
	}
	return packageNames.Replace(s)
}
func collision(n, sha string) string {
	ext := path.Ext(n)
	return strings.TrimSuffix(n, ext) + "_" + sha[:8] + ext
}
func skip(n string) bool {
	return strings.Contains(n, "_diffs_") || strings.Contains(n, "_forward_compdb_") || strings.HasSuffix(n, ".cbsu.cab") || strings.HasPrefix(n, "baseless_")
}
func kb(n string) bool {
	return strings.Contains(n, "windows10.0-kb") || strings.Contains(n, "windows11.0-kb") || strings.HasPrefix(n, "ssu-")
}
func metadata(n string) bool {
	return strings.HasSuffix(n, ".cab") && (strings.Contains(n, "aggregatedmetadata") || strings.Contains(n, "desktopdeployment"))
}
func selectFiles(u *Update, p Packs, lang string, eds []string) (map[string]item, bool, error) {
	files := map[string]item{}
	sizes := map[string]int64{}
	for _, sha := range sortedKeys(u.Files) {
		f := u.Files[sha]
		n := u.clean(f.Name)
		lower := strings.ToLower(n)
		if skip(lower) {
			continue
		}
		size, _ := f.Size.Int64()
		it := item{f, sha}
		if old, ok := files[n]; ok {
			key := collision(n, sha)
			if size > sizes[n] {
				key = collision(n, old.SHA1)
				files[n] = it
				sizes[n] = size
				it = old
			}
			if _, ok := files[key]; ok {
				return nil, false, upstream("FILENAME_COLLISION")
			}
			files[key] = it
			continue
		}
		files[n] = it
		sizes[n] = size
	}
	// Resolve express/differential variants before selecting a language pack.
	alias := map[string]string{}
	for n := range files {
		alias[strings.ToLower(n)] = n
	}
	remove := func(n string) {
		if k, ok := alias[n]; ok {
			delete(files, k)
			delete(alias, n)
		}
	}
	for n := range alias {
		if kb(n) && strings.HasSuffix(n, "-express.cab") {
			base := strings.TrimSuffix(n, "-express.cab")
			remove(n)
			if _, ok := alias[base+".cab"]; ok {
				remove(base + ".psf")
			}
		}
	}
	major := buildParts(u.Build)[0]
	for n := range alias {
		if strings.HasSuffix(n, ".psf") && (!kb(n) || strings.Contains(n, "-express") || major < 17763 && oldDelta.MatchString(n)) {
			base := strings.TrimSuffix(n, ".psf")
			remove(n)
			if strings.Contains(base, strings.ToLower(u.Arch)+"_") || strings.Contains(base, "arm64.x86_") || strings.Contains(base, "arm64.arm_") || alias[base+".esd"] != "" {
				remove(base + ".cab")
			}
		}
	}
	if lang == "" {
		if len(eds) > 0 {
			return nil, false, bad("UNSUPPORTED_COMBINATION")
		}
		return nonempty(files, false)
	}
	groups, ok := p[lang]
	if !ok {
		return nil, false, bad("UNSUPPORTED_LANG")
	}
	out := map[string]item{}
	wanted := map[string]bool{}
	onlyUpdates := len(eds) == 1 && eds[0] == "UPDATEONLY"
	wub := len(eds) == 1 && eds[0] == "WUBFILE"
	apps := false
	allEditions := len(eds) == 0
	if len(eds) == 0 {
		eds = sortedKeys(groups)
	}
	if !onlyUpdates && !wub {
		for _, e := range eds {
			values, ok := groups[e]
			if !ok {
				return nil, false, bad("UNSUPPORTED_COMBINATION")
			}
			for _, v := range values {
				wanted[v] = true
			}
			if !allEditions && (e == "APP" || e == "APP_MOMENT") {
				apps = true
			}
			if e == "APP" {
				for _, v := range groups["APP_MOMENT"] {
					wanted[v] = true
				}
			}
		}
	}
	foundUpdate := false
	build := buildParts(u.Build)[0]
	matched := map[string]bool{}
	for n, it := range files {
		l := strings.ToLower(n)
		if wub {
			if strings.Contains(l, "windowsupdatebox.exe") {
				out[n] = it
			}
			continue
		}
		if strings.HasSuffix(l, ".msu") && alias[strings.TrimSuffix(l, ".msu")+".cab"] != "" {
			continue
		}
		isUpdate := kb(l) && !strings.Contains(l, "-baseless")
		extra := (isUpdate || build > 21380 && metadata(l))
		if apps {
			extra = metadata(l) && strings.Contains(l, "aggregatedmetadata")
		}
		selected := wanted[it.SHA256] || wanted[n] || wanted[it.Name]
		if extra || selected {
			out[n] = it
			foundUpdate = foundUpdate || isUpdate
		}
		if selected {
			matched[it.SHA256] = true
			matched[n] = true
			matched[it.Name] = true
		}
	}
	for v := range wanted {
		if !matched[v] {
			if n := u.clean(v); !u.SHA256Ready && files[n].SHA1 != "" {
				out[n] = files[n]
			} else {
				return nil, false, bad("MISSING_FILES")
			}
		}
	}
	if onlyUpdates && !foundUpdate {
		return nil, false, bad("NOT_CUMULATIVE_UPDATE")
	}
	return nonempty(out, foundUpdate)
}
func nonempty(f map[string]item, upd bool) (map[string]item, bool, error) {
	if len(f) == 0 {
		return nil, false, upstream("NO_FILES")
	}
	return f, upd, nil
}

type compDB struct {
	XMLName xml.Name `xml:"CompDB"`
	Arch    string   `xml:"BuildArch,attr"`
	Tags    []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:"Value,attr"`
	} `xml:"Tags>Tag"`
	Payloads []struct {
		Hash string `xml:"PayloadHash,attr"`
		Size string `xml:"PayloadSize,attr"`
	} `xml:"Packages>Package>Payload>PayloadItem"`
}

// ImportPack records an explicitly assembled edition set only when every payload matches the update.
func (s *Store) ImportPack(id, lang, edition string, paths []string) error {
	u, e := s.Get(id)
	if e != nil {
		return e
	}
	if !(langRE.MatchString(lang) || lang == "neutral") || !editionRE.MatchString(edition) || len(paths) == 0 {
		return bad("INVALID_PACK")
	}
	known := map[string]string{}
	for _, f := range u.Files {
		if old, ok := known[f.SHA256]; ok && old != f.Size.String() {
			return bad("CONFLICTING_SIZE")
		}
		if f.SHA256 != "" {
			known[f.SHA256] = f.Size.String()
		}
	}
	selected := map[string]bool{}
	for _, file := range paths {
		f, e := os.Open(file)
		if e != nil {
			return e
		}
		raw, e := limited(f)
		f.Close()
		if e != nil {
			return e
		}
		var d compDB
		if e = xml.Unmarshal(raw, &d); e != nil {
			return e
		}
		norm := func(a string) string { return strings.ReplaceAll(strings.ToLower(a), "x64", "amd64") }
		if d.Arch != "" && norm(d.Arch) != norm(u.Arch) {
			return bad("ARCH_MISMATCH")
		}
		for _, tag := range d.Tags {
			if strings.EqualFold(tag.Name, "language") && !strings.EqualFold(tag.Value, lang) && !strings.EqualFold(tag.Value, "neutral") {
				return bad("LANG_MISMATCH")
			}
			if strings.EqualFold(tag.Name, "edition") && !strings.EqualFold(tag.Value, edition) && !strings.EqualFold(tag.Value, "neutral") {
				return bad("EDITION_MISMATCH")
			}
		}
		if len(d.Payloads) == 0 {
			return bad("EMPTY_COMPDB")
		}
		for _, it := range d.Payloads {
			h := strings.ToLower(it.Hash)
			if !sha256RE.MatchString(h) {
				b, e := base64.StdEncoding.DecodeString(it.Hash)
				if e != nil || len(b) != 32 {
					return bad("INVALID_SHA256")
				}
				h = hex.EncodeToString(b)
			}
			size, e := strconv.ParseUint(it.Size, 10, 63)
			if e != nil || known[h] != strconv.FormatUint(size, 10) {
				return fmt.Errorf("CompDB payload absent or size mismatch: %s", h)
			}
			selected[h] = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, e := s.Packs(id)
	if e != nil {
		return e
	}
	if p == nil {
		p = Packs{}
	}
	if p[lang] == nil {
		p[lang] = map[string][]string{}
	}
	p[lang][edition] = sortedKeys(selected)
	file := filepath.Join(s.dir, "packs", id+".json.gz")
	return atomicWrite(file, func(f *os.File) error {
		z := gzip.NewWriter(f)
		if e := json.NewEncoder(z).Encode(p); e != nil {
			return e
		}
		return z.Close()
	})
}
