package uup

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type record struct {
	id, rev, title, version, product string
	files                            map[string]File
}
type records map[string]*record

func attr(e xml.StartElement, k string) string {
	for _, a := range e.Attr {
		if a.Name.Local == k {
			return a.Value
		}
	}
	return ""
}
func digest(s string, n int) string {
	b, e := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if e != nil || len(b) != n {
		return ""
	}
	return hex.EncodeToString(b)
}
func (r *record) parse(fragment string) error {
	d := xml.NewDecoder(strings.NewReader("<fragment>" + fragment + "</fragment>"))
	var stack []string
	for {
		tok, e := d.Token()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return upstream("XML_PARSE_ERROR")
		}
		switch v := tok.(type) {
		case xml.Directive:
			return upstream("XML_PARSE_ERROR")
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			stack = append(stack, v.Name.Local)
			if len(stack) > 128 {
				return upstream("XML_PARSE_ERROR")
			}
			switch v.Name.Local {
			case "UpdateIdentity":
				if len(stack) == 2 || len(stack) == 3 && stack[1] == "Update" {
					id, rev := strings.ToLower(attr(v, "UpdateID")), attr(v, "RevisionNumber")
					n, e := strconv.ParseUint(rev, 10, 32)
					if !validID(id) || strings.Contains(id, "_") || e != nil || n == 0 {
						return upstream("INVALID_UPDATE_IDENTITY")
					}
					if r.id != "" && (r.id != id || r.rev != rev) {
						return upstream("CONFLICTING_UPDATE_IDENTITY")
					}
					r.id, r.rev = id, rev
				}
			case "Title":
				var t string
				if e = d.DecodeElement(&t, &v); e != nil {
					return e
				}
				stack = stack[:len(stack)-1]
				if r.title == "" {
					r.title = t
				}
			case "ProductReleaseInstalled":
				if s := attr(v, "Version"); s != "" && s != "10.0.0.0" {
					r.product, r.version = attr(v, "Name"), s
				}
			case "ExtendedProperties":
				if r.version == "" {
					r.version, r.product = attr(v, "ReleaseVersion"), attr(v, "ProductName")
				}
			case "File":
				if len(stack) < 2 || stack[len(stack)-2] != "Files" {
					continue
				}
				var f struct {
					Digests []struct {
						Algorithm string `xml:"Algorithm,attr"`
						Value     string `xml:",chardata"`
					} `xml:"AdditionalDigest"`
				}
				if e = d.DecodeElement(&f, &v); e != nil {
					return e
				}
				stack = stack[:len(stack)-1]
				key := digest(attr(v, "Digest"), 20)
				name := attr(v, "FileName")
				size := attr(v, "Size")
				if key == "" || name == "" {
					return upstream("INVALID_FILE_METADATA")
				}
				if _, e = strconv.ParseUint(size, 10, 63); e != nil {
					return upstream("INVALID_FILE_METADATA")
				}
				file := File{Name: name, Size: json.Number(size)}
				for _, h := range f.Digests {
					if strings.EqualFold(h.Algorithm, "SHA256") {
						file.SHA256 = digest(h.Value, 32)
						if file.SHA256 == "" {
							return upstream("INVALID_SHA256")
						}
					}
				}
				if old, ok := r.files[key]; ok && file != old {
					return upstream("CONFLICTING_FILE_METADATA")
				}
				r.files[key] = file
			}
		}
	}
}
func (rs records) page(body string, seen map[string]bool) (bool, cookie, error) {
	var next cookie
	var truncated bool
	d := xml.NewDecoder(strings.NewReader("<result>" + body + "</result>"))
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return false, next, upstream("XML_PARSE_ERROR")
		}
		switch v := tok.(type) {
		case xml.Directive:
			return false, next, upstream("XML_PARSE_ERROR")
		case xml.StartElement:
			switch v.Name.Local {
			case "NewCookie":
				if e = d.DecodeElement(&next, &v); e != nil {
					return false, next, e
				}
			case "Truncated":
				if e = d.DecodeElement(&truncated, &v); e != nil {
					return false, next, e
				}
			case "UpdateInfo", "Update":
				var row struct {
					ID  string
					Xml struct {
						Inner string `xml:",innerxml"`
						Text  string `xml:",chardata"`
					}
				}
				if e = d.DecodeElement(&row, &v); e != nil {
					return false, next, e
				}
				if row.ID == "" {
					continue
				}
				if _, e = strconv.ParseUint(row.ID, 10, 32); e != nil {
					return false, next, upstream("INVALID_UPDATE_IDENTITY")
				}
				seen[row.ID] = true
				if len(seen) > 65536 {
					return false, next, upstream("SYNC_SIZE_LIMIT")
				}
				r := rs[row.ID]
				if r == nil {
					r = &record{files: map[string]File{}}
					rs[row.ID] = r
				}
				fragment := strings.TrimSpace(row.Xml.Text)
				if !strings.HasPrefix(fragment, "<") {
					fragment = row.Xml.Inner
				}
				if fragment != "" {
					if e = r.parse(fragment); e != nil {
						return false, next, e
					}
				}
			}
		}
	}
	return truncated, next, nil
}

var buildInTitle = regexp.MustCompile(`\b([1-9][0-9]{3,5}\.[0-9]+)\b`)

func (rs records) build(p Profile) (map[string]*Update, error) {
	out := map[string]*Update{}
	for _, r := range rs {
		if r.id == "" || len(r.files) == 0 {
			continue
		}
		id := r.id
		if r.rev != "1" {
			id += "_rev." + r.rev
		}
		build := strings.TrimPrefix(r.version, "10.0.")
		if !versionRE.MatchString(build) || build == "0.0" || build == "1.0.0.0" {
			build = buildInTitle.FindString(r.title)
		}
		if build == "" {
			continue
		}
		arch := p.Arch
		parts := strings.Split(strings.ToLower(r.product), ".")
		switch a := parts[len(parts)-1]; a {
		case "amd64", "arm64", "arm", "x86":
			arch = a
		}
		title := r.title
		if title == "" {
			title = r.product + " (" + build + ")"
		}
		all := true
		for _, f := range r.files {
			if f.SHA256 == "" {
				all = false
			}
		}
		u := &Update{Info: Info{Title: title, Arch: arch, Build: build, Created: time.Now().Unix(), Ring: p.Ring, Flight: p.Flight, Branch: p.Branch, FetchArch: p.Arch, CheckBuild: p.Build, SKU: json.Number(strconv.Itoa(p.SKU)), ReleaseType: p.Type, SHA256Ready: all}, Files: r.files}
		if p.ThisOnly {
			u.Flags = []string{"thisonly"}
		}
		u.TargetRelease = json.Number(p.TargetRelease)
		u.UpgradeTo = p.UpgradeTo // the links are only issued to a client asking the same way
		if err := u.validate(); err != nil {
			return nil, err
		}
		if _, ok := out[id]; ok {
			return nil, upstream("CONFLICTING_UPDATE_IDENTITY")
		}
		out[id] = u
	}
	return out, nil
}

// ImportSync accepts an authorized SyncUpdates response without retaining its cookie or raw SOAP.
func (s *Store) ImportSync(raw []byte, p Profile) (int, error) {
	if len(raw) > maxMetadata {
		return 0, errors.New("metadata exceeds size limit")
	}
	body, e := soapResult(raw, "SyncUpdates")
	if e != nil {
		return 0, e
	}
	rs := records{}
	more, _, e := rs.page(body, map[string]bool{})
	if e != nil {
		return 0, e
	}
	if more {
		return 0, upstream("INCOMPLETE_SYNC")
	}
	items, e := rs.build(p)
	if e != nil {
		return 0, e
	}
	if len(items) == 0 {
		return 0, upstream("NO_UPDATE_FOUND")
	}
	for id, u := range items {
		if _, e = s.Save(id, u); e != nil {
			return 0, e
		}
	}
	return len(items), nil
}
