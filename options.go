package uup

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type optionVersion struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Query         string            `json:"query"`
	Count         int               `json:"count"`
	Architectures []string          `json:"architectures"`
	LatestBuild   string            `json:"latestBuild"`
	LatestBuilds  map[string]string `json:"latestBuilds"`
}

type optionFamily struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Versions []optionVersion `json:"versions"`
}

type optionChannel struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Ring          string            `json:"ring"`
	Query         string            `json:"query"`
	Count         int               `json:"count"`
	Architectures []string          `json:"architectures"`
	LatestBuild   string            `json:"latestBuild"`
	LatestBuilds  map[string]string `json:"latestBuilds"`
}

type catalogOptions struct {
	Families      []optionFamily  `json:"families"`
	Channels      []optionChannel `json:"channels"`
	Architectures []string        `json:"architectures"`
}

var (
	versionCodeRE = regexp.MustCompile(`(?i)\bversion\s+(\d{2}H[12])\b`)
	serverYearRE  = regexp.MustCompile(`(?i)\bWindows\s+Server\s+(20\d{2})\b`)
	yearTokenRE   = regexp.MustCompile(`\b(20[1-9]\d)\b`)
)

func buildMajor(build string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(build), ".")
	return major
}

func isServerSKU(raw json.Number) bool {
	if raw == "" {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return false
	}
	switch n {
	case 7, 8, 12, 13, 79, 80, 120, 145, 146, 147, 148, 159, 160, 406, 407, 408:
		return true
	}
	return false
}

func classifyFamily(info Info) (id, name string) {
	if isServerSKU(info.SKU) {
		return "windows-server", "Windows Server"
	}
	lower := strings.ToLower(info.Title)
	switch {
	case strings.Contains(lower, "windows server"), strings.Contains(lower, "server operating system"):
		return "windows-server", "Windows Server"
	case strings.Contains(lower, "windows 11"):
		return "windows11", "Windows 11"
	case strings.Contains(lower, "windows 10"):
		return "windows10", "Windows 10"
	}
	parts := buildParts(info.Build)
	if len(parts) > 0 {
		if parts[0] >= 22000 {
			return "windows11", "Windows 11"
		}
		if parts[0] >= 10240 {
			return "windows10", "Windows 10"
		}
	}
	return "windows", "Windows"
}

func isLtscSKU(raw json.Number) bool {
	if raw == "" {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err == nil && (n == 125 || n == 126 || n == 191)
}

func classifyVersion(familyID string, info Info) (id, name, query string) {
	major := buildMajor(info.Build)
	ring := strings.ToUpper(strings.TrimSpace(info.Ring))
	if familyID == "windows-server" {
		if ring != "" && ring != "RETAIL" && major != "" {
			q := info.Build
			if q == "" {
				q = major
			}
			return "insider-" + major, "Insider (" + major + ")", q
		}
		if m := serverYearRE.FindStringSubmatch(info.Title); len(m) == 2 {
			yr := m[1]
			label := yr
			if major != "" {
				label = yr + " (" + major + ")"
			}
			return yr, label, "Windows Server " + yr
		}
		switch major {
		case "26100":
			q := info.Build
			if q == "" {
				q = major
			}
			return "2025", "2025 (26100)", q
		case "25398":
			return "23h2", "23H2 (25398)", "25398"
		case "20348":
			return "2022", "2022 (20348)", "20348"
		case "17763":
			return "2019", "2019 (17763)", "17763"
		}
		if m := versionCodeRE.FindStringSubmatch(info.Title); len(m) == 2 {
			code := strings.ToUpper(m[1])
			label := code
			if major != "" {
				label = code + " (" + major + ")"
			}
			return strings.ToLower(code), label, major
		}
		if m := yearTokenRE.FindStringSubmatch(info.Title); len(m) == 2 {
			yr := m[1]
			label := yr
			if major != "" {
				label = yr + " (" + major + ")"
			}
			return yr, label, yr
		}
	} else {
		if isLtscSKU(info.SKU) {
			switch major {
			case "26100":
				q := info.Build
				if q == "" {
					q = major
				}
				return "24h2-ltsc", "24H2 LTSC (26100)", q
			case "19044":
				return "ltsc-2021", "LTSC 2021 (19044)", "19044"
			case "17763":
				return "ltsc-2019", "LTSC 2019 (17763)", "17763"
			}
		}
		if m := versionCodeRE.FindStringSubmatch(info.Title); len(m) == 2 {
			code := strings.ToUpper(m[1])
			label := code
			if major != "" {
				label = code + " (" + major + ")"
			}
			q := major
			if q == "" {
				q = code
			}
			return strings.ToLower(code), label, q
		}
		if familyID == "windows11" {
			parts := buildParts(info.Build)
			if len(parts) > 0 && parts[0] >= 27000 {
				return "canary-" + major, "Canary (" + major + ")", major
			}
			switch major {
			case "26200":
				return "25h2", "25H2 (26200)", "26200"
			case "26120":
				return "24h2-insider", "Insider (26120)", "26120"
			case "26100":
				return "24h2", "24H2 (26100)", "26100"
			case "22631":
				return "23h2", "23H2 (22631)", "22631"
			case "22621":
				return "22h2", "22H2 (22621)", "22621"
			case "22000":
				return "21h2", "21H2 (22000)", "22000"
			}
		}
		if familyID == "windows10" {
			switch major {
			case "19045":
				return "22h2", "22H2 (19045)", "19045"
			case "19044":
				return "ltsc-2021", "LTSC 2021 (19044)", "19044"
			case "17763":
				return "ltsc-2019", "LTSC 2019 (17763)", "17763"
			}
		}
	}
	if major != "" {
		return "build-" + major, "Build " + major, major
	}
	return "other", "Other", ""
}

func classifyChannel(info Info) (id, name, ring string) {
	r := strings.ToUpper(strings.TrimSpace(info.Ring))
	lower := strings.ToLower(info.Title + " " + info.Branch + " " + info.Flight)
	switch r {
	case "RETAIL":
		return "retail", "Public Release", "RETAIL"
	case "RP":
		return "release-preview", "Release Preview", "RP"
	case "WIS":
		return "beta", "Beta Channel", "WIS"
	case "WIF":
		if strings.Contains(lower, "canary") {
			return "canary", "Canary Channel", "CANARY"
		}
		return "dev", "Dev Channel", "WIF"
	case "CANARY":
		return "canary", "Canary Channel", "CANARY"
	case "EXTERNAL":
		if strings.Contains(lower, "canary") {
			return "canary", "Canary Channel", "CANARY"
		}
		if strings.Contains(lower, "beta") {
			return "beta", "Beta Channel", "WIS"
		}
		if strings.Contains(lower, "release preview") {
			return "release-preview", "Release Preview", "RP"
		}
		if strings.Contains(lower, "insider") || strings.Contains(lower, "dev") {
			return "dev", "Dev Channel", "WIF"
		}
	}
	switch {
	case strings.Contains(lower, "canary"):
		return "canary", "Canary Channel", "CANARY"
	case strings.Contains(lower, "release preview"):
		return "release-preview", "Release Preview", "RP"
	case strings.Contains(lower, "beta"):
		return "beta", "Beta Channel", "WIS"
	case strings.Contains(lower, "insider preview"):
		return "dev", "Dev Channel", "WIF"
	default:
		return "retail", "Public Release", "RETAIL"
	}
}

func archOrder(a string) int {
	switch a {
	case "arm64":
		return 0
	case "amd64":
		return 1
	case "x86":
		return 2
	case "arm":
		return 3
	default:
		return 9
	}
}

func sortArches(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for a := range m {
		if a != "" {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		oi, oj := archOrder(out[i]), archOrder(out[j])
		if oi != oj {
			return oi < oj
		}
		return out[i] < out[j]
	})
	return out
}

func familyOrder(id string) int {
	switch id {
	case "windows11":
		return 0
	case "windows-server":
		return 1
	case "windows10":
		return 2
	default:
		return 9
	}
}

func versionTier(id string) int {
	lower := strings.ToLower(id)
	switch {
	case strings.Contains(lower, "canary"):
		return 2
	case strings.Contains(lower, "insider") || strings.Contains(lower, "dev") || strings.Contains(lower, "beta"):
		return 1
	default:
		return 0
	}
}

func channelOrder(id string) int {
	switch id {
	case "retail":
		return 0
	case "release-preview":
		return 1
	case "beta":
		return 2
	case "dev":
		return 3
	case "canary":
		return 4
	default:
		return 9
	}
}

func (s *Store) Options() catalogOptions {
	s.mu.RLock()
	infos := make(map[string]Info, len(s.infos))
	for id, info := range s.infos {
		infos[id] = info
	}
	s.mu.RUnlock()
	return buildCatalogOptions(infos)
}

func buildCatalogOptions(infos map[string]Info) catalogOptions {
	type verAcc struct {
		id           string
		name         string
		query        string
		count        int
		arches       map[string]struct{}
		latestBuild  string
		latestBuilds map[string]string
		allMatch     bool
		majors       map[string]struct{}
	}
	type famAcc struct {
		id       string
		name     string
		versions map[string]*verAcc
	}
	type chanAcc struct {
		id           string
		name         string
		ring         string
		count        int
		arches       map[string]struct{}
		latestBuild  string
		latestBuilds map[string]string
	}

	families := map[string]*famAcc{}
	channels := map[string]*chanAcc{}
	allArches := map[string]struct{}{}

	for id, info := range infos {
		if info.Arch != "" {
			allArches[info.Arch] = struct{}{}
		}
		fid, fname := classifyFamily(info)
		fa := families[fid]
		if fa == nil {
			fa = &famAcc{id: fid, name: fname, versions: map[string]*verAcc{}}
			families[fid] = fa
		}

		vid, vname, vquery := classifyVersion(fid, info)
		va := fa.versions[vid]
		if va == nil {
			va = &verAcc{
				id:           vid,
				name:         vname,
				query:        vquery,
				arches:       map[string]struct{}{},
				latestBuilds: map[string]string{},
				allMatch:     true,
				majors:       map[string]struct{}{},
			}
			fa.versions[vid] = va
		}
		va.count++
		if info.Arch != "" {
			va.arches[info.Arch] = struct{}{}
		}
		if va.latestBuild == "" || newer(info.Build, va.latestBuild) {
			va.latestBuild = info.Build
		}
		if info.Arch != "" {
			if prev := va.latestBuilds[info.Arch]; prev == "" || newer(info.Build, prev) {
				va.latestBuilds[info.Arch] = info.Build
			}
		}
		if m := buildMajor(info.Build); m != "" {
			va.majors[m] = struct{}{}
		}
		haystack := strings.ToLower(info.Title + " " + info.Build + " " + id)
		if va.query != "" && !strings.Contains(haystack, strings.ToLower(va.query)) {
			va.allMatch = false
		}

		cid, cname, cring := classifyChannel(info)
		ca := channels[cid]
		if ca == nil {
			ca = &chanAcc{
				id:           cid,
				name:         cname,
				ring:         cring,
				arches:       map[string]struct{}{},
				latestBuilds: map[string]string{},
			}
			channels[cid] = ca
		}
		ca.count++
		if info.Arch != "" {
			ca.arches[info.Arch] = struct{}{}
		}
		if ca.latestBuild == "" || newer(info.Build, ca.latestBuild) {
			ca.latestBuild = info.Build
		}
		if info.Arch != "" {
			if prev := ca.latestBuilds[info.Arch]; prev == "" || newer(info.Build, prev) {
				ca.latestBuilds[info.Arch] = info.Build
			}
		}
	}

	famList := make([]optionFamily, 0, len(families))
	for _, fa := range families {
		vers := make([]optionVersion, 0, len(fa.versions))
		for _, va := range fa.versions {
			q := va.query
			if !va.allMatch || q == "" {
				q = buildMajor(va.latestBuild)
			}
			vers = append(vers, optionVersion{
				ID:            va.id,
				Name:          va.name,
				Query:         q,
				Count:         va.count,
				Architectures: sortArches(va.arches),
				LatestBuild:   va.latestBuild,
				LatestBuilds:  va.latestBuilds,
			})
		}
		sort.Slice(vers, func(i, j int) bool {
			ti, tj := versionTier(vers[i].ID), versionTier(vers[j].ID)
			if ti != tj {
				return ti < tj
			}
			if vers[i].LatestBuild != vers[j].LatestBuild {
				return newer(vers[i].LatestBuild, vers[j].LatestBuild)
			}
			return vers[i].ID > vers[j].ID
		})
		famList = append(famList, optionFamily{
			ID:       fa.id,
			Name:     fa.name,
			Versions: vers,
		})
	}
	sort.Slice(famList, func(i, j int) bool {
		oi, oj := familyOrder(famList[i].ID), familyOrder(famList[j].ID)
		if oi != oj {
			return oi < oj
		}
		return famList[i].Name < famList[j].Name
	})

	chanList := make([]optionChannel, 0, len(channels))
	for _, ca := range channels {
		chanList = append(chanList, optionChannel{
			ID:            ca.id,
			Name:          ca.name,
			Ring:          ca.ring,
			Query:         ca.latestBuild,
			Count:         ca.count,
			Architectures: sortArches(ca.arches),
			LatestBuild:   ca.latestBuild,
			LatestBuilds:  ca.latestBuilds,
		})
	}
	sort.Slice(chanList, func(i, j int) bool {
		oi, oj := channelOrder(chanList[i].ID), channelOrder(chanList[j].ID)
		if oi != oj {
			return oi < oj
		}
		return chanList[i].Name < chanList[j].Name
	})

	return catalogOptions{
		Families:      famList,
		Channels:      chanList,
		Architectures: sortArches(allArches),
	}
}
