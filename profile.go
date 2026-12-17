package uup

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var versionRE = regexp.MustCompile(`^[0-9]{4,10}(\.[0-9]{1,10})?$`)

func param(q url.Values, k, fallback string) string {
	if !q.Has(k) {
		return fallback
	}
	return q.Get(k)
}
func ParseProfile(q url.Values, latest string) (Profile, error) {
	p := Profile{Arch: strings.ToLower(param(q, "arch", "amd64")), Ring: strings.ToUpper(param(q, "ring", "WIF")), Flight: strings.ToLower(param(q, "flight", "Active")), Build: strings.ToLower(param(q, "build", "latest")), Type: strings.ToLower(param(q, "type", "Production"))}
	if ring, target, ok := strings.Cut(p.Ring, ":"); ok {
		if _, e := strconv.ParseInt(target, 10, 32); e != nil {
			return p, bad("UNKNOWN_RING")
		}
		p.Ring, p.TargetRelease = ring, target
	}
	if build, flags, ok := strings.Cut(p.Build, "+"); ok {
		p.Build = build
		for _, v := range strings.Split(flags, ",") {
			if v == "thisonly" {
				p.ThisOnly = true
			} else {
				return p, bad("UNKNOWN_FLAG")
			}
		}
	}
	switch p.Arch {
	case "all", "arm64", "amd64", "x86", "arm":
	default:
		return p, bad("UNKNOWN_ARCH")
	}
	switch p.Ring {
	case "DEV":
		p.Ring = "WIF"
	case "BETA":
		p.Ring = "WIS"
	case "RELEASEPREVIEW":
		p.Ring = "RP"
	case "RP", "WIF", "WIS", "RETAIL", "CANARY":
	default:
		return p, bad("UNKNOWN_RING")
	}
	switch p.Flight {
	case "active":
		p.Flight = "Active"
		if p.Ring == "RP" {
			p.Flight = "Current"
		}
	case "current":
		p.Flight = "Current"
	case "mainline":
		p.Flight = "Mainline"
	case "skip":
		if p.Ring != "WIF" {
			return p, bad("UNKNOWN_COMBINATION")
		}
		p.Flight = "Skip"
	default:
		return p, bad("UNKNOWN_FLIGHT")
	}
	switch p.Type {
	case "production":
		p.Type = "Production"
	case "test":
		p.Type = "Test"
	default:
		return p, bad("UNKNOWN_TYPE")
	}
	if p.Build == "latest" {
		p.Build = latest
		if p.Build == "" {
			p.Build = "26100.1"
		}
	}
	p.Build = strings.TrimPrefix(p.Build, "10.0.")
	if !versionRE.MatchString(p.Build) {
		return p, bad("ILLEGAL_BUILD")
	}
	major, minor, ok := strings.Cut(p.Build, ".")
	if !ok {
		minor = "0"
	}
	n, e := strconv.ParseUint(major, 10, 32)
	if e != nil || n < 9841 {
		return p, bad("ILLEGAL_BUILD")
	}
	m, e := strconv.ParseUint(minor, 10, 32)
	if e != nil {
		return p, bad("ILLEGAL_MINOR")
	}
	p.Build = "10.0." + strconv.FormatUint(n, 10) + "." + strconv.FormatUint(m, 10)
	switch {
	case p.Ring == "CANARY":
		p.Branch = "rs_prerelease"
	case n >= 26100:
		p.Branch = "ge_release"
	case n >= 25398:
		p.Branch = "zn_release"
	case n >= 22621:
		p.Branch = "ni_release"
	case n >= 22000:
		p.Branch = "co_release"
	case n >= 20348:
		p.Branch = "fe_release"
	case n >= 19041:
		p.Branch = "vb_release"
	case n >= 17763:
		p.Branch = "rs5_release"
	default:
		p.Branch = "rs_prerelease"
	}
	sku, e := strconv.ParseUint(param(q, "sku", "48"), 10, 32)
	if e != nil {
		return p, bad("ILLEGAL_SKU")
	}
	p.SKU = int(sku)
	return p, nil
}
