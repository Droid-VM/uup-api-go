package uup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Microsoft Root Certificate Authority 2011, Microsoft's FE3-specific TLS chain.
// DER SHA-256: 847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61.
//
//go:embed fe3-root.pem
var rootPEM []byte

const endpoint = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx"
const service = "http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService"
const soapNS = "http://www.w3.org/2003/05/soap-envelope"

type Profile struct {
	Arch, Ring, Flight, Build, Type, Branch string
	SKU                                     int
	ThisOnly                                bool
	TargetRelease                           string
	// UpgradeTo is the Windows 11 version, e.g. 25H2, an older client asks to be upgraded to.
	UpgradeTo string
}
type Client struct {
	http       *http.Client
	ticketFile string
	// LocationsDir optionally holds authorized GetExtendedUpdateInfo2 SOAP responses named <update-id>.xml.
	LocationsDir string
}

func NewClient(ticketFile string) (*Client, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("invalid FE3 trust anchor")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	c := &Client{http: &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, ticketFile: ticketFile}
	// Some systemd-resolved installations configure NSS but do not install
	// /etc/resolv.conf. netgo otherwise tries localhost:53 on those hosts.
	if runtime.GOOS == "linux" && firstNameserver("/etc/resolv.conf") == "" {
		for _, p := range []string{"/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve/resolv.conf"} {
			if ns := firstNameserver(p); ns != "" {
				if err := c.SetDNS(ns); err != nil {
					return nil, err
				}
				break
			}
		}
	}
	return c, nil
}
func firstNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 65536))
	for sc.Scan() {
		v := strings.Fields(sc.Text())
		if len(v) >= 2 && v[0] == "nameserver" {
			if _, e := netip.ParseAddr(v[1]); e == nil {
				return v[1]
			}
		}
	}
	return ""
}

// SetDNS configures DNS for outgoing FE3 connections only. Call it before serving.
func (c *Client) SetDNS(server string) error {
	ep, e := netip.ParseAddrPort(server)
	if e != nil {
		addr, e := netip.ParseAddr(server)
		if e != nil {
			return errors.New("DNS server must be an IP address or IP:port")
		}
		ep = netip.AddrPortFrom(addr, 53)
	}
	if ep.Port() == 0 {
		return errors.New("invalid DNS port")
	}
	dns := net.Dialer{Timeout: 5 * time.Second}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dns.DialContext(ctx, network, ep.String())
	}}
	dialer := &net.Dialer{Resolver: resolver, Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	trans := c.http.Transport.(*http.Transport).Clone()
	trans.DialContext = dialer.DialContext
	c.http.Transport = trans
	return nil
}
func esc(s string) string    { var b bytes.Buffer; _ = xml.EscapeText(&b, []byte(s)); return b.String() }
func tag(k, v string) string { return "<" + k + ">" + esc(v) + "</" + k + ">" }
func (c *Client) ticket() (string, error) {
	if c.ticketFile == "" {
		return "", nil
	}
	st, e := os.Lstat(c.ticketFile)
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return "", errors.New("ticket must be a private regular file (mode 0600 or 0400)")
	}
	f, e := os.Open(c.ticketFile)
	if e != nil {
		return "", e
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(st, current) {
		return "", errors.New("device ticket changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	v := strings.TrimSpace(string(b))
	if e != nil || len(b) > 65536 || v == "" || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r > 126 }) != -1 {
		return "", errors.New("invalid device ticket file")
	}
	return tag("Device", v), nil
}

type rawXML struct {
	Inner string `xml:",innerxml"`
}

func soapResult(raw []byte, method string) (string, error) {
	var result string
	var found, closed bool
	// Keep namespace bindings inherited from the envelope while descending to Body/response/result.
	d := xml.NewDecoder(bytes.NewReader(raw))
	stack := []xml.Name{}
	for {
		tok, e := d.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", upstream("XML_PARSE_ERROR")
		}
		switch v := tok.(type) {
		case xml.Directive:
			return "", upstream("XML_PARSE_ERROR")
		case xml.StartElement:
			if closed {
				return "", upstream("XML_PARSE_ERROR")
			}
			stack = append(stack, v.Name)
			if len(stack) > 128 {
				return "", upstream("XML_PARSE_ERROR")
			}
			if len(stack) == 4 && stack[0] == (xml.Name{Space: soapNS, Local: "Envelope"}) && stack[1] == (xml.Name{Space: soapNS, Local: "Body"}) && stack[2] == (xml.Name{Space: service, Local: method + "Response"}) && v.Name == (xml.Name{Space: service, Local: method + "Result"}) {
				var out rawXML
				if e = d.DecodeElement(&out, &v); e != nil {
					return "", upstream("XML_PARSE_ERROR")
				}
				if found {
					return "", upstream("XML_PARSE_ERROR")
				}
				found = true
				result = out.Inner
				stack = stack[:len(stack)-1]
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				closed = true
			}
		}
	}
	if found && closed {
		return result, nil
	}
	return "", upstream("XML_PARSE_ERROR")
}
func (c *Client) call(ctx context.Context, method, body string) (string, error) {
	// Server cache fills already carry the configured end-to-end deadline.
	// Keep a per-call fallback for clients using an unbounded context directly.
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 75*time.Second)
		defer cancel()
	}
	dest := endpoint
	if method == "GetExtendedUpdateInfo2" {
		dest += "/secured"
	}
	ticket, ok := ctx.Value(ticketSnapshot{}).(string)
	var e error
	if !ok {
		ticket, e = c.ticket()
	}
	if e != nil {
		return "", upstream("WU_TICKET_FILE_ERROR")
	}
	var id [16]byte
	if _, e = rand.Read(id[:]); e != nil {
		return "", e
	}
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
	now := time.Now().UTC()
	// Header and body values originating outside this function are XML-escaped by tag().
	envelope := `<s:Envelope xmlns:s="%s" xmlns:a="http://www.w3.org/2005/08/addressing">
<s:Header>
 <a:Action s:mustUnderstand="1">%s/%s</a:Action><a:MessageID>urn:uuid:%s</a:MessageID>
 <a:To s:mustUnderstand="1">%s</a:To>
 <o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
  xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">
  <u:Timestamp><u:Created>%s</u:Created><u:Expires>%s</u:Expires></u:Timestamp>
  <w:WindowsUpdateTicketsToken xmlns:w="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization" u:id="ClientMSA">
   <TicketType Name="MSA" Version="1.0" Policy="MBI_SSL">%s</TicketType>
  </w:WindowsUpdateTicketsToken>
 </o:Security>
</s:Header><s:Body><%s xmlns="%s">%s</%s></s:Body></s:Envelope>`
	env := fmt.Sprintf(envelope, soapNS, service, method, uuid, dest, now.Format(time.RFC3339), now.Add(2*time.Minute).Format(time.RFC3339), ticket, method, service, body, method)
	req, e := http.NewRequestWithContext(ctx, "POST", dest, strings.NewReader(env))
	if e != nil {
		return "", e
	}
	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	req.Header.Set("User-Agent", "Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.0")
	res, e := c.http.Do(req)
	if e != nil {
		var cert *tls.CertificateVerificationError
		var dns *net.DNSError
		switch {
		case errors.As(e, &dns):
			return "", upstream("WU_DNS_FAILED")
		case errors.As(e, &cert):
			return "", upstream("WU_TLS_VERIFICATION_FAILED")
		case errors.Is(e, context.DeadlineExceeded):
			return "", upstream("WU_REQUEST_TIMED_OUT")
		}
		return "", upstream("WU_REQUEST_FAILED")
	}
	defer res.Body.Close()
	var reply io.Reader = res.Body
	if res.StatusCode != http.StatusOK {
		reply = io.LimitReader(res.Body, 64<<10)
	}
	raw, e := limited(reply)
	if e != nil {
		switch {
		case errors.Is(e, errMetadataSize):
			return "", upstream("WU_RESPONSE_SIZE")
		case errors.Is(e, context.DeadlineExceeded):
			return "", upstream("WU_REQUEST_TIMED_OUT")
		case errors.Is(e, context.Canceled):
			return "", context.Canceled
		default:
			return "", upstream("WU_RESPONSE_READ_FAILED")
		}
	}
	if left, ok := ctx.Value(scanBudget{}).(*int); ok {
		*left -= len(raw)
		if *left < 0 {
			return "", upstream("SYNC_SIZE_LIMIT")
		}
	}
	if res.StatusCode != 200 {
		if res.StatusCode == 429 || res.StatusCode == 503 {
			return "", ratePause(res.Header.Get("Retry-After"))
		}
		if res.StatusCode == 401 || res.StatusCode == 403 || bytes.Contains(raw, []byte(":InvalidSecurity</")) {
			return "", upstream("WU_AUTH_REQUIRED")
		}
		return "", upstream("WU_REQUEST_FAILED")
	}
	return soapResult(raw, method)
}
func (p Profile) attrs() string {
	ring, channel := "External", map[string]string{"WIF": "Dev", "WIS": "Beta", "RP": "ReleasePreview", "CANARY": "CanaryChannel"}[p.Ring]
	on, retail := "1", "0"
	if p.Ring == "RETAIL" {
		ring, on, retail = "Retail", "0", "1"
	}
	family, install, kind := "Windows.Desktop", "Client", "WinNT"
	switch p.SKU {
	case 7, 8, 12, 13, 79, 80, 120, 145, 146, 147, 148, 159, 160, 406, 407, 408:
		family, install, kind = "Windows.Server", "Server", "ServerNT"
	}
	extra := ""
	if p.ThisOnly {
		extra += "&MediaBranch=" + p.Branch
	}
	if p.TargetRelease != "" {
		extra += "&FlightUpgradeTarget=" + p.TargetRelease
	}
	if p.UpgradeTo != "" {
		// Without a passed compatibility check Microsoft only offers updates of the installed version.
		// 25H2 shares the check of 24H2.
		extra += "&UpgEx_GE24H2=Green&GStatus_GE24H2=2&TargetReleaseVersion=" + p.UpgradeTo + "&TargetProductVersion=Windows 11"
	}
	return "E:App=WU_OS&AppVer=" + p.Build + "&OSVersion=" + p.Build + "&OSArchitecture=" + p.Arch + "&DeviceFamily=" + family + "&InstallationType=" + install + "&ProductType=" + kind + "&OSSkuId=" + strconv.Itoa(p.SKU) + "&FlightRing=" + ring + "&FlightingBranchName=" + channel + "&FlightContent=" + p.Flight + "&IsRetailOS=" + retail + "&IsFlightingEnabled=" + on + "&OSUILocale=en-US&InstallLanguage=en-US&AllowInPlaceUpgrade=1&ReleaseType=" + p.Type + "&CurrentBranch=" + p.Branch + extra
}

type cookie struct{ Expiration, EncryptedData string }

func (k cookie) valid() bool {
	return k.Expiration != "" && k.EncryptedData != "" && len(k.EncryptedData) <= 65536
}

// Public Windows client category revisions used in the SyncUpdates profile.
var baselineRevisions = [...]int{1, 10, 105939029, 105995585, 106017178, 107825194, 10809856, 11, 117765322, 129905029, 130040030, 130040031, 130040032, 130040033, 133399034, 138372035, 138372036, 139536037, 139536038, 139536039, 139536040, 142045136, 158941041, 158941042, 158941043, 158941044, 159776047, 160733048, 160733049, 160733050, 160733051, 160733055, 160733056, 161870057, 161870058, 161870059, 17, 19, 2, 23110993, 23110994, 23110995, 23110996, 23110999, 23111000, 23111001, 23111002, 23111003, 23111004, 2359974, 2359977, 24513870, 28880263, 296374060, 3, 30077688, 30486944, 316003061, 326686062, 326686063, 327065581, 327072300, 327072305, 327100345, 5143990, 5169043, 5169044, 5169047, 59830006, 59830007, 59830008, 60484010, 62450018, 62450019, 62450020, 69801474, 8788830, 8806526, 9125350, 9154769, 98959022, 98959023, 98959024, 98959025, 98959026}

func installedCategories() string {
	var ids strings.Builder
	for _, id := range baselineRevisions {
		ids.WriteString(tag("int", strconv.Itoa(id)))
	}
	return ids.String()
}

type scanBudget struct{}

func withScanBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(scanBudget{}).(*int); ok {
		return ctx
	}
	remaining := 2 * maxMetadata
	return context.WithValue(ctx, scanBudget{}, &remaining)
}
func (c *Client) Scan(ctx context.Context, p Profile) (map[string]*Update, error) {
	ctx = withScanBudget(ctx)
	now := time.Now().UTC().Format(time.RFC3339)
	s, e := c.call(ctx, "GetCookie", "<oldCookie>"+tag("Expiration", now)+"</oldCookie>"+tag("lastChange", now)+tag("currentTime", now)+tag("protocolVersion", "2.0"))
	if e != nil {
		return nil, e
	}
	var k cookie
	if e = xml.Unmarshal([]byte("<cookie>"+s+"</cookie>"), &k); e != nil || !k.valid() {
		return nil, upstream("INVALID_COOKIE")
	}
	baseProduct := "Client.OS.rs2"
	if strings.Contains(p.attrs(), "DeviceFamily=Windows.Server") {
		baseProduct = "Server.OS"
	}
	cached := map[string]bool{}
	all := map[string]*Update{}
	collector := records{}
	for page := 0; page < 16; page++ {
		var ids strings.Builder
		for _, v := range sortedKeys(cached) {
			ids.WriteString(tag("int", v))
		}
		body := "<cookie>" + tag("Expiration", k.Expiration) + tag("EncryptedData", k.EncryptedData) + "</cookie>" +
			`<parameters>
 <ExpressQuery>false</ExpressQuery>
 <InstalledNonLeafUpdateIDs>` + installedCategories() + `</InstalledNonLeafUpdateIDs>
 <OtherCachedUpdateIDs>` + ids.String() + `</OtherCachedUpdateIDs>
 <SkipSoftwareSync>false</SkipSoftwareSync><NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
 <AlsoPerformRegularSync>true</AlsoPerformRegularSync><ComputerSpec/>
 <ExtendedUpdateInfoParameters>
  <XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType><XmlUpdateFragmentType>LocalizedProperties</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
  <Locales><string>en-US</string></Locales>
 </ExtendedUpdateInfoParameters><ClientPreferredLanguages/>
 <ProductsParameters>` + tag("SyncCurrentVersionOnly", strconv.FormatBool(p.ThisOnly)) +
			tag("DeviceAttributes", p.attrs()) +
			tag("CallerAttributes", "E:Profile=AUv2&Acquisition=1&Interactive=1&IsSeeker=1&Id=MoUpdateOrchestrator") +
			tag("Products", "PN="+baseProduct+"."+p.Arch+"&PrimaryOSProduct=1&Repairable=1&V="+p.Build+"&ReofferUpdate=1") +
			"</ProductsParameters></parameters>"
		s, e = c.call(ctx, "SyncUpdates", body)
		if e != nil {
			return nil, e
		}
		prior := len(cached)
		more, next, e := collector.page(s, cached)
		if e != nil {
			return nil, e
		}
		if !more {
			all, e = collector.build(p)
			if e != nil {
				return nil, e
			}
			if len(all) == 0 {
				return nil, upstream("NO_UPDATE_FOUND")
			}
			return all, nil
		}
		if !next.valid() || len(cached) == prior {
			return nil, upstream("INCOMPLETE_SYNC")
		}
		k = next
	}
	return nil, upstream("INCOMPLETE_SYNC")
}

type location struct {
	URL, UUID string
	Expire    int64
}

var fileUUID = regexp.MustCompile(`(?i)/files/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(?:/|$)`)

func safeLocation(raw string) (location, error) {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 16384 || u.User != nil || u.Host == "" || u.Host != u.Hostname() || !strings.HasPrefix(raw, u.Scheme+"://") || strings.ContainsAny(raw, " \t\r\n\\#") || (u.Scheme != "https" && u.Scheme != "http") {
		return location{}, upstream("UNEXPECTED_DELIVERY_URL")
	}
	h := strings.ToLower(u.Hostname())
	if !(strings.HasSuffix(h, ".delivery.mp.microsoft.com") || h == "download.windowsupdate.com" || strings.HasSuffix(h, ".download.windowsupdate.com") || h == "download.microsoft.com") {
		return location{}, upstream("UNEXPECTED_DELIVERY_HOST")
	}
	// FileUrl is a signed publisher URL. Its scheme is part of the transport contract.
	l := location{URL: raw}
	if m := fileUUID.FindStringSubmatch(u.Path); m != nil {
		l.UUID = m[1]
	}
	if u.Query().Has("P1") {
		expiry, err := strconv.ParseInt(u.Query().Get("P1"), 10, 64)
		if err != nil || expiry <= 0 {
			return location{}, upstream("INVALID_LINK_EXPIRY")
		}
		l.Expire = expiry
	}
	return l, nil
}

// Prefer a usable publisher-issued HTTPS alternative, never manufacture one.
func preferLocation(candidate, current location, now int64) bool {
	live := func(l location) bool { return l.Expire == 0 || l.Expire > now }
	if live(candidate) != live(current) {
		return live(candidate)
	}
	secure := func(l location) bool { return strings.HasPrefix(l.URL, "https://") }
	if secure(candidate) != secure(current) {
		return secure(candidate)
	}
	return candidate.Expire > current.Expire
}
func locations(result string) (map[string]location, error) {
	var r struct {
		Files []struct{ FileDigest, Url string } `xml:"FileLocations>FileLocation"`
	}
	if e := xml.Unmarshal([]byte("<r>"+result+"</r>"), &r); e != nil {
		return nil, upstream("XML_PARSE_ERROR")
	}
	out := map[string]location{}
	now := time.Now().Unix()
	for _, f := range r.Files {
		d, e := base64.StdEncoding.DecodeString(f.FileDigest)
		if e != nil || len(d) != 20 {
			continue
		}
		l, e := safeLocation(f.Url)
		if e != nil {
			return nil, e
		}
		key := hex.EncodeToString(d)
		old, exists := out[key]
		if !exists || preferLocation(l, old, now) {
			out[key] = l
		}
	}
	if len(out) == 0 {
		return nil, upstream("EMPTY_FILELIST")
	}
	return out, nil
}
func (c *Client) Resolve(ctx context.Context, id string, i Info) (map[string]location, error) {
	if !validID(id) {
		return nil, bad("INCORRECT_ID")
	}
	if c.LocationsDir != "" {
		f, e := os.Open(filepath.Join(c.LocationsDir, id+".xml"))
		if e == nil {
			defer f.Close()
			raw, e := limited(f)
			if e != nil {
				return nil, e
			}
			res, e := soapResult(raw, "GetExtendedUpdateInfo2")
			if e != nil {
				return nil, e
			}
			return locations(res)
		}
		if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	uuid, rev, ok := strings.Cut(id, "_rev.")
	if !ok {
		rev = "1"
	}
	p := Profile{Arch: i.FetchArch, Ring: i.Ring, Flight: i.Flight, Build: i.CheckBuild, Type: i.ReleaseType, Branch: i.Branch, SKU: 48, TargetRelease: i.TargetRelease.String(), UpgradeTo: i.UpgradeTo}
	for _, v := range i.Flags {
		if v == "thisonly" {
			p.ThisOnly = true
		}
	}
	if p.Arch == "" {
		p.Arch = i.Arch
	}
	if p.Ring == "" {
		p.Ring = "RETAIL"
	}
	if p.Type == "" {
		p.Type = "Production"
	}
	if p.Build == "" {
		p.Build = "10.0." + i.Build
	}
	if n, e := i.SKU.Int64(); e == nil {
		p.SKU = int(n)
	}
	s, e := c.call(ctx, "GetExtendedUpdateInfo2", "<updateIDs><UpdateIdentity>"+tag("UpdateID", uuid)+tag("RevisionNumber", rev)+"</UpdateIdentity></updateIDs><infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType></infoTypes>"+tag("deviceAttributes", p.attrs()))
	if e != nil {
		return nil, e
	}
	return locations(s)
}
