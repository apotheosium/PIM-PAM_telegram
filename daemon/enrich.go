package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

const dash = "—"

type GeoInfo struct {
	Country     string
	CountryCode string
	Region      string
	City        string
	Postal      string
	Continent   string
	Timezone    string
	ISP         string
	Org         string
	ASN         string
	Domain      string
	PTR         string
	MapURL      string
	Lat         float64
	Lon         float64
	HasCoords   bool
	Private     bool
	GeoFailed   bool
}

func newDashGeo() GeoInfo {
	return GeoInfo{
		Country: dash, CountryCode: dash, Region: dash, City: dash, Postal: dash,
		Continent: dash, Timezone: dash, ISP: dash, Org: dash, ASN: dash,
		Domain: dash, PTR: dash, MapURL: dash,
	}
}

func (g GeoInfo) Coords() string {
	if g.HasCoords {
		return fmt.Sprintf("%.4f, %.4f", g.Lat, g.Lon)
	}
	if g.Private {
		return "локальный/приватный IP — координаты недоступны"
	}
	if g.GeoFailed {
		return "геолокация недоступна"
	}
	return dash
}

// Enrichment is everything the daemon learned about the incoming connection
// besides what PAM provided.
type Enrichment struct {
	Port           int
	KeyName        string
	KeyType        string
	KeyFingerprint string
	AuthMethod     string
	Geo            GeoInfo
}

func dashIfEmpty(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return dash
	}
	return s
}

func authMethodDisplay(method string) string {
	switch method {
	case "publickey":
		return "publickey"
	case "password":
		return "вход по паролю"
	case "keyboard-interactive", "keyboard-interactive/pam":
		return "keyboard-interactive"
	default:
		return method
	}
}

// enrich resolves the SSH key info from the sshd auth log and geolocation of IP.
func (d *Daemon) enrich(ctx context.Context, req Request) Enrichment {
	en := Enrichment{
		KeyName:        "неизвестно (нет записи в логе sshd)",
		KeyType:        dash,
		KeyFingerprint: dash,
		AuthMethod:     dash,
		Geo:            newDashGeo(),
	}
	if fields := strings.Fields(req.SSHConnection); len(fields) >= 2 {
		if p, err := strconv.Atoi(fields[1]); err == nil && p > 0 {
			en.Port = p
		}
	}

	if info := d.lookupAuthLog(ctx, req.User, req.RHost); info != nil {
		if info.Port > 0 {
			en.Port = info.Port
		}
		en.AuthMethod = dashIfEmpty(info.Method)
		if info.Method == "publickey" && info.Fingerprint != "" {
			en.KeyType = dashIfEmpty(info.KeyType)
			en.KeyFingerprint = info.Fingerprint
			comment := d.findKeyComment(req.User, info.Fingerprint)
			if comment != "" {
				en.KeyName = comment
			} else {
				en.KeyName = dashIfEmpty(info.KeyType)
			}
		} else {
			en.KeyName = authMethodDisplay(info.Method)
		}
	}

	en.Geo = d.geoInfo(ctx, req.RHost)
	return en
}

type authLogInfo struct {
	Method      string
	KeyType     string
	Fingerprint string
	Port        int
}

// parseAcceptedLine parses an OpenSSH "Accepted ..." log line.
// Example:
//
//	Accepted publickey for alice from 203.0.113.5 port 4242 ssh2: ED25519 SHA256:abc...
//	Accepted password for alice from 203.0.113.5 port 4242 ssh2
func parseAcceptedLine(line string) (user, ip string, info authLogInfo, ok bool) {
	idx := strings.Index(line, "Accepted ")
	if idx < 0 {
		return "", "", authLogInfo{}, false
	}
	toks := strings.Fields(line[idx:])
	if len(toks) < 8 || toks[0] != "Accepted" || toks[2] != "for" || toks[4] != "from" || toks[6] != "port" {
		return "", "", authLogInfo{}, false
	}
	port, err := strconv.Atoi(toks[7])
	if err != nil {
		port = 0
	}
	info.Method = toks[1]
	info.Port = port
	user = toks[3]
	ip = toks[5]
	for i := 8; i < len(toks); i++ {
		tok := toks[i]
		if strings.HasPrefix(tok, "SHA256:") || strings.HasPrefix(tok, "MD5:") {
			info.Fingerprint = strings.TrimRight(tok, ",;")
			if i > 8 {
				info.KeyType = toks[i-1]
			}
			break
		}
	}
	return user, ip, info, true
}

func tailLines(path string, maxBytes int64) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	start := int64(0)
	size := st.Size()
	if size > maxBytes {
		start = size - maxBytes
	}
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, err
	}
	if start > 0 {
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			buf = buf[i+1:]
		} else {
			buf = nil
		}
	}
	return strings.Split(string(buf), "\n"), nil
}

func (d *Daemon) lookupAuthLog(ctx context.Context, username, ip string) *authLogInfo {
	search := func(lines []string) *authLogInfo {
		for i := len(lines) - 1; i >= 0; i-- {
			u, from, info, ok := parseAcceptedLine(lines[i])
			if !ok || u != username || from != ip {
				continue
			}
			res := info
			return &res
		}
		return nil
	}

	for _, path := range d.cfg.AuthLogPaths {
		if path == "" {
			continue
		}
		lines, err := tailLines(path, 512*1024)
		if err != nil {
			continue
		}
		if info := search(lines); info != nil {
			return info
		}
	}

	if !d.cfg.journalctlFallback() {
		return nil
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		return nil
	}
	jctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(jctx, "journalctl", "-u", "ssh", "-u", "sshd",
		"-n", "300", "--no-pager", "-o", "cat").Output()
	if len(out) == 0 {
		return nil
	}
	return search(strings.Split(string(out), "\n"))
}

var sshKeyTypes = map[string]bool{
	"ssh-rsa":                                  true,
	"ssh-dss":                                  true,
	"ssh-ed25519":                              true,
	"ecdsa-sha2-nistp256":                      true,
	"ecdsa-sha2-nistp384":                      true,
	"ecdsa-sha2-nistp521":                      true,
	"sk-ssh-ed25519@openssh.com":               true,
	"sk-ecdsa-sha2-nistp256@openssh.com":       true,
	"ssh-rsa-cert-v01@openssh.com":             true,
	"ssh-ed25519-cert-v01@openssh.com":         true,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
	"ecdsa-sha2-nistp384-cert-v01@openssh.com": true,
	"ecdsa-sha2-nistp521-cert-v01@openssh.com": true,
}

func isSSHKeyType(s string) bool {
	return sshKeyTypes[s]
}

// commentFromAuthorizedKeys finds the key with the given SHA256 fingerprint in
// an authorized_keys file and returns its comment (the human key name).
func commentFromAuthorizedKeys(path, fingerprint string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if !isSSHKeyType(fields[i]) {
				continue
			}
			blob, err := base64.StdEncoding.DecodeString(fields[i+1])
			if err != nil {
				break
			}
			sum := sha256.Sum256(blob)
			fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
			if fp != fingerprint {
				break
			}
			// The comment is everything after the base64 blob on the line.
			if idx := strings.Index(line, fields[i]); idx >= 0 {
				rest := line[idx+len(fields[i]):]
				rest = strings.TrimSpace(rest)
				rest = strings.TrimPrefix(rest, fields[i+1])
				return strings.TrimSpace(rest)
			}
			return ""
		}
	}
	return ""
}

func (d *Daemon) findKeyComment(username, fingerprint string) string {
	if fingerprint == "" {
		return ""
	}
	home := ""
	if u, err := user.Lookup(username); err == nil {
		home = u.HomeDir
	}
	for _, tmpl := range d.cfg.AuthorizedKeysFiles {
		if tmpl == "" {
			continue
		}
		path := tmpl
		if strings.HasPrefix(path, "~/") {
			if home == "" {
				continue
			}
			path = filepathJoin(home, strings.TrimPrefix(path, "~/"))
		} else if path == "~" {
			if home == "" {
				continue
			}
			path = home
		}
		path = strings.ReplaceAll(path, "%u", username)
		path = strings.ReplaceAll(path, "%h", home)
		if comment := commentFromAuthorizedKeys(path, fingerprint); comment != "" {
			return comment
		}
	}
	return ""
}

func filepathJoin(home, rel string) string {
	return strings.TrimRight(home, "/") + "/" + rel
}

func isNonPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 (CGNAT, RFC 6598)
		if v4[0] == 100 && v4[1]&0xc0 == 64 {
			return true
		}
	}
	return false
}

func lookupPTR(ipStr string) string {
	if net.ParseIP(ipStr) == nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ipStr)
	if err != nil || len(names) == 0 {
		return ""
	}
	for i := range names {
		names[i] = strings.TrimSuffix(names[i], ".")
	}
	res := strings.Join(names, ", ")
	if len(res) > 200 {
		res = res[:200]
	}
	return res
}

type geoCacheEntry struct {
	info    GeoInfo
	expires time.Time
}

type ipwhoResponse struct {
	Success     bool     `json:"success"`
	Message     string   `json:"message"`
	Country     string   `json:"country"`
	CountryCode string   `json:"country_code"`
	Region      string   `json:"region"`
	City        string   `json:"city"`
	Postal      string   `json:"postal"`
	Latitude    *float64 `json:"latitude"`
	Longitude   *float64 `json:"longitude"`
	Continent   string   `json:"continent"`
	Timezone    struct {
		ID  string `json:"id"`
		UTC string `json:"utc"`
	} `json:"timezone"`
	Connection struct {
		ASN    int    `json:"asn"`
		Org    string `json:"org"`
		ISP    string `json:"isp"`
		Domain string `json:"domain"`
	} `json:"connection"`
}

func (d *Daemon) geoInfo(parent context.Context, ipStr string) GeoInfo {
	g := newDashGeo()
	if !d.cfg.geoIPEnabled() {
		return g
	}
	ip := net.ParseIP(ipStr)
	private := isNonPublicIP(ip)
	g.Private = private && ip != nil

	var ptrCh chan string
	if d.cfg.geoIPPTR() {
		ptrCh = make(chan string, 1)
		go func() { ptrCh <- lookupPTR(ipStr) }()
	}

	if ip != nil && !private {
		g = d.fetchGeoInfo(ipStr)
		g.Private = false
	}
	if ptrCh != nil {
		if ptr := <-ptrCh; ptr != "" {
			g.PTR = ptr
		}
	}
	return g
}

func (d *Daemon) fetchGeoInfo(ipStr string) GeoInfo {
	now := time.Now()
	d.geoMu.Lock()
	if e, ok := d.geoCache[ipStr]; ok && now.Before(e.expires) {
		d.geoMu.Unlock()
		return e.info
	}
	d.geoMu.Unlock()

	g := newDashGeo()
	fail := func() GeoInfo {
		g.GeoFailed = true
		return g
	}

	endpoint := strings.ReplaceAll(d.cfg.GeoIPURLTemplate, "{ip}", url.PathEscape(ipStr))
	timeout := time.Duration(d.cfg.GeoIPTimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fail()
	}
	req.Header.Set("User-Agent", "pam-telegram-daemon/"+version)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return fail()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail()
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fail()
	}
	var r ipwhoResponse
	if err := json.Unmarshal(body, &r); err != nil || !r.Success {
		return fail()
	}

	g.Country = dashIfEmpty(r.Country)
	g.CountryCode = dashIfEmpty(r.CountryCode)
	g.Region = dashIfEmpty(r.Region)
	g.City = dashIfEmpty(r.City)
	g.Postal = dashIfEmpty(r.Postal)
	g.Continent = dashIfEmpty(r.Continent)
	g.Timezone = dashIfEmpty(r.Timezone.ID)
	if r.Timezone.UTC != "" {
		g.Timezone += " (UTC" + r.Timezone.UTC + ")"
	}
	g.ISP = dashIfEmpty(r.Connection.ISP)
	g.Org = dashIfEmpty(r.Connection.Org)
	g.Domain = dashIfEmpty(r.Connection.Domain)
	if r.Connection.ASN != 0 {
		g.ASN = fmt.Sprintf("AS%d", r.Connection.ASN)
	}
	if r.Latitude != nil && r.Longitude != nil {
		g.HasCoords = true
		g.Lat = *r.Latitude
		g.Lon = *r.Longitude
		g.MapURL = fmt.Sprintf("https://www.openstreetmap.org/?mlat=%.4f&mlon=%.4f#map=12/%.4f/%.4f",
			g.Lat, g.Lon, g.Lat, g.Lon)
	}

	d.geoMu.Lock()
	d.geoCache[ipStr] = geoCacheEntry{info: g, expires: now.Add(10 * time.Minute)}
	d.geoMu.Unlock()
	return g
}
