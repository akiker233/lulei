package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMultiSiteAndAutomaticBan(t *testing.T) {
	binary := os.Getenv("LULEI_TEST_OPENRESTY")
	if binary == "" {
		t.Skip("set LULEI_TEST_OPENRESTY to an OpenResty executable")
	}
	originA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "alpha "+r.URL.RequestURI()+" "+r.Header.Get("X-Forwarded-For"))
	}))
	defer originA.Close()
	originB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bytes/") {
			w.Header().Set("Content-Length", "600000")
			_, _ = io.WriteString(w, strings.Repeat("x", 600000))
			return
		}
		if r.URL.Path == "/downloads/large" {
			_, _ = io.WriteString(w, strings.Repeat("x", 8192))
			return
		}
		_, _ = io.WriteString(w, "bravo")
	}))
	defer originB.Close()
	db, err := openDB(filepath.Join(t.TempDir(), "sites.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var ports []int
	var reserved []net.Listener
	for range 3 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		reserved = append(reserved, listener)
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	for _, listener := range reserved {
		_ = listener.Close()
	}
	e := &edge{binary: binary, edgeSettings: edgeSettings{
		Root: t.TempDir(), HTTPListen: net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[0])),
		TLSListen: net.JoinHostPort("127.0.0.1", strconv.Itoa(ports[1])),
		HTTPPort:  ports[0], TLSPort: ports[1], ControlPort: ports[2],
	}}
	if err := e.start(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.signal("quit"); err != nil {
			t.Error(err)
		}
		select {
		case <-e.done:
		case <-time.After(18 * time.Second):
			t.Error("OpenResty did not exit")
		}
	})
	const password = "local-test-password"
	ops := &operations{db: db, edge: e}
	runtime := &panelRuntime{username: "operator"}
	panel := newPanel(db, e, password, runtime, ops, nil)
	var cookie *http.Cookie
	admin := func(path string, form url.Values, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1"+path, nil)
		if form != nil {
			r = httptest.NewRequest(http.MethodPost, "https://127.0.0.1"+path, strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if authenticated {
			r.AddCookie(cookie)
		}
		rec := httptest.NewRecorder()
		panel.ServeHTTP(rec, r)
		return rec
	}
	if rec := admin("/", nil, false); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("admin auth status = %d", rec.Code)
	}
	if rec := admin("/login", nil, false); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `type="password"`) {
		t.Fatalf("login form missing: status %d", rec.Code)
	}
	if rec := admin("/login", url.Values{"username": {"admin"}, "password": {"incorrect"}}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("incorrect login status = %d", rec.Code)
	}
	if rec := admin("/login", url.Values{"username": {"admin"}, "password": {password}}, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old admin account still logs in: %d", rec.Code)
	}
	signIn := admin("/login", url.Values{"username": {"operator"}, "password": {password}}, false)
	cookies := signIn.Result().Cookies()
	if signIn.Code != http.StatusSeeOther || len(cookies) != 1 ||
		!cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("login did not set a protected cookie: status %d", signIn.Code)
	}
	cookie = cookies[0]
	if rec := admin("/sites/save", url.Values{"id": {"0"}}, true); rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF status = %d", rec.Code)
	}
	if list := admin("/", nil, true); list.Code != http.StatusOK || strings.Contains(list.Body.String(), "id=\"site-form\"") {
		t.Fatal("site form should only appear when requested")
	}
	page := admin("/?new=1", nil, true)
	token := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || len(token) != 2 {
		t.Fatalf("admin form missing: status %d", page.Code)
	}
	form := func(name, domain, origin string) url.Values {
		return url.Values{
			"id": {"0"}, "name": {name}, "domain": {domain}, "origin": {origin},
			"enabled": {"on"}, "csrf": {token[1]}, "max_requests": {"10"},
			"window": {"3"}, "ban": {"5"}, "connections": {"20"}, "download_kib": {"0"},
		}
	}
	alpha := form("Alpha", "alpha.test", originA.URL)
	bravo := form("Bravo", "bravo.test", originB.URL)
	bravo.Set("cache_prefix", "/assets/")
	bravo.Del("domain")
	bravo.Set("domains", "bravo.test\r\ncdn.bravo.test\r\n*.near.bravo.test")
	for _, values := range []url.Values{alpha, bravo} {
		if rec := admin("/sites/save", values, true); rec.Code != http.StatusSeeOther {
			t.Fatalf("publish %s: status %d, %s", values.Get("domain"), rec.Code, rec.Body.String())
		}
	}
	edit := admin("/?edit=2", nil, true)
	if edit.Code != http.StatusOK ||
		!strings.Contains(edit.Body.String(), ">bravo.test\ncdn.bravo.test\n*.near.bravo.test</textarea>") {
		t.Fatalf("site editor did not load domains in order: %d", edit.Code)
	}
	missingPrimary := form("Missing primary", "old-form.test", originB.URL)
	missingPrimary.Set("domains", "\nonly-alias.test")
	if rec := admin("/sites/save", missingPrimary, true); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "请在第一行填写主域名") {
		t.Fatalf("missing primary domain status = %d", rec.Code)
	}
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	request := func(host, path string, wantStatus int) (string, http.Header) {
		t.Helper()
		r, err := http.NewRequest(http.MethodGet, "http://"+e.HTTPListen+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = host
		r.Header.Set("X-Forwarded-For", "203.0.113.24")
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != wantStatus {
			t.Fatalf("%s%s: got %d, want %d, body %q, read error %v", host, path, resp.StatusCode, wantStatus, body, err)
		}
		return string(body), resp.Header
	}
	request("unknown.test", "/", http.StatusNotFound)
	if got, _ := request("bravo.test", "/", http.StatusOK); got != "bravo" {
		t.Fatalf("unexpected Bravo origin response: %q", got)
	}
	request("cdn.bravo.test", "/", http.StatusOK)
	request("one.near.bravo.test", "/", http.StatusOK)
	request("deep.one.near.bravo.test", "/", http.StatusNotFound)
	if rec := admin("/sites/save", form("Conflict", "cdn.bravo.test", originB.URL), true); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "cdn.bravo.test 已由站点 Bravo 使用") {
		t.Fatalf("duplicate alias status = %d: %s", rec.Code, rec.Body.String())
	}
	request("bravo.test", "/assets/demo", http.StatusOK)
	if _, headers := request("bravo.test", "/assets/demo", http.StatusOK); headers.Get("X-Cache-Status") != "HIT" {
		t.Fatalf("cache status = %q, want HIT", headers.Get("X-Cache-Status"))
	}
	for range 10 {
		if body, _ := request("alpha.test", "/demo?q=1", http.StatusOK); body != "alpha /demo?q=1 127.0.0.1" {
			t.Fatalf("unexpected Alpha origin response: %q", body)
		}
	}
	_, headers := request("alpha.test", "/", http.StatusTooManyRequests)
	if headers.Get("Retry-After") == "" {
		t.Fatal("automatic ban did not send Retry-After")
	}
	request("bravo.test", "/", http.StatusOK)

	// Missing certificate must leave the published HTTP site and its settings intact.
	alpha.Set("id", "1")
	alpha.Set("tls", "on")
	if rec := admin("/sites/save", alpha, true); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "配置检查失败") {
		t.Fatalf("invalid TLS publish: status %d", rec.Code)
	}
	request("alpha.test", "/", http.StatusTooManyRequests)
	time.Sleep(5150 * time.Millisecond)
	request("alpha.test", "/", http.StatusOK)

	if rec := admin("/sites/delete", url.Values{"id": {"1"}, "csrf": {token[1]}, "confirm": {"on"}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete Alpha: status %d", rec.Code)
	}
	request("alpha.test", "/", http.StatusNotFound)
	request("bravo.test", "/", http.StatusOK)

	// Publish a valid certificate, confirm redirect, and exercise proxying over TLS.
	trust := writeTestCert(t, e.Root, "bravo.test", "cdn.bravo.test", "*.near.bravo.test")
	bravo.Set("id", "2")
	bravo.Set("tls", "on")
	if rec := admin("/sites/save", bravo, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("publish Bravo TLS: status %d, %s", rec.Code, rec.Body.String())
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if _, headers := request("bravo.test", "/secure?q=1", http.StatusPermanentRedirect); headers.Get("Location") != "https://bravo.test:"+strconv.Itoa(e.TLSPort)+"/secure?q=1" {
		t.Fatalf("unexpected TLS redirect: %q", headers.Get("Location"))
	}
	secure := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, e.TLSListen)
		},
	}}
	resp, err := secure.Get("https://bravo.test:" + strconv.Itoa(e.TLSPort) + "/secure")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "bravo" {
		t.Fatalf("unexpected TLS response: %d %q (%v)", resp.StatusCode, body, err)
	}

	for _, alias := range []string{"cdn.bravo.test", "one.near.bravo.test"} {
		response, err := secure.Get("https://" + alias + ":" + strconv.Itoa(e.TLSPort) + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("TLS alias %s: %d", alias, response.StatusCode)
		}
	}

	sharedTrust := writeTestCert(t, e.Root, "*.shared.test")
	certPath := filepath.Join(e.Root, "tls", "_wildcard.shared.test")
	chain, err := os.ReadFile(filepath.Join(certPath, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(certPath, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	rec := admin("/certificates/add", url.Values{
		"csrf": {token[1]}, "name": {"Shared TLS"}, "chain": {string(chain)}, "key": {string(key)},
	}, true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("certificate import status = %d", rec.Code)
	}
	certs, err := listCertificates(context.Background(), db)
	if err != nil || len(certs) != 1 {
		t.Fatalf("certificate list = %v (%v)", certs, err)
	}
	for _, domain := range []string{"one.shared.test", "two.shared.test", "other.test"} {
		values := form(domain, domain, originB.URL)
		values.Set("certificate_id", certs[0].ID)
		values.Set("tls", "on")
		want := http.StatusSeeOther
		if domain == "other.test" {
			want = http.StatusBadRequest
		}
		if reply := admin("/sites/save", values, true); reply.Code != want {
			t.Fatalf("use shared certificate for %s: got %d, want %d", domain, reply.Code, want)
		}
	}
	certs, err = listCertificates(context.Background(), db)
	if err != nil || certs[0].Used != 2 {
		t.Fatalf("shared certificate usage = %v (%v)", certs, err)
	}
	sharedClient := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: sharedTrust, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, e.TLSListen)
		},
	}}
	for _, domain := range []string{"one.shared.test", "two.shared.test"} {
		response, err := sharedClient.Get("https://" + domain + ":" + strconv.Itoa(e.TLSPort) + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != 200 {
			t.Fatalf("%s shared TLS status = %d", domain, response.StatusCode)
		}
	}
	certID := certs[0].ID
	manageURL := "/certificates?edit=" + certID
	if rec := admin(manageURL, nil, false); rec.Code != http.StatusSeeOther ||
		strings.Contains(rec.Body.String(), "BEGIN PRIVATE KEY") {
		t.Fatal("unauthenticated certificate editor returned private material")
	}
	editor := admin(manageURL, nil, true)
	markup := html.UnescapeString(editor.Body.String())
	if editor.Code != http.StatusOK || editor.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(markup, string(chain)) || !strings.Contains(markup, string(key)) {
		t.Fatal("certificate editor did not return the current PEM")
	}
	rename := url.Values{"csrf": {token[1]}, "id": {certID}, "name": {"Renamed TLS"},
		"chain": {strings.ReplaceAll(string(chain), "\n", "\r\n")}, "key": {strings.ReplaceAll(string(key), "\n", "\r\n")}, "pem_generation": {certs[0].Generation}}
	if rec := admin("/certificates/update", rename, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("rename with prefilled PEM returned %d", rec.Code)
	}
	var storedName, generation string
	if err := db.QueryRow("SELECT name,generation FROM certificates WHERE id=?", certID).Scan(&storedName, &generation); err != nil ||
		storedName != "Renamed TLS" || generation != certs[0].Generation {
		t.Fatalf("rename changed the certificate generation: %s %s (%v)", storedName, generation, err)
	}
	if rec := admin("/certificates", nil, true); !strings.Contains(rec.Body.String(), "签发品牌") ||
		!strings.Contains(rec.Body.String(), "自签名") {
		t.Fatal("certificate page did not render the issuer")
	}
	panelChoice := url.Values{"csrf": {token[1]}, "certificate_id": {certID}, "host": {"other.test"}}
	if rec := admin("/settings/tls", panelChoice, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("panel accepted a certificate that does not cover its host: %d", rec.Code)
	}
	panelChoice.Set("host", "one.shared.test")
	if rec := admin("/settings/tls", panelChoice, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("setting the panel certificate returned %d: %s", rec.Code, rec.Body.String())
	}
	configured := &panelRuntime{public: true}
	tlsConfig, err := configured.startTLS(context.Background(), db, e.Root)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
	probePanel := func(pool *x509.CertPool) {
		t.Helper()
		client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{ServerName: "one.shared.test", RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("selected panel certificate HTTP response: %d", resp.StatusCode)
		}
	}
	probePanel(sharedTrust)
	wantExport := url.Values{"csrf": {token[1]}, "id": {certID}, "format": {"bundle"}}
	if rec := admin("/certificates/export", wantExport, false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("private key export without authentication: %d", rec.Code)
	}
	if rec := admin("/certificates/export", url.Values{"id": {certID}, "format": {"bundle"}}, true); rec.Code != http.StatusForbidden {
		t.Fatalf("private key export without CSRF: %d", rec.Code)
	}
	exported := admin("/certificates/export", wantExport, true)
	archive, err := zip.NewReader(bytes.NewReader(exported.Body.Bytes()), int64(exported.Body.Len()))
	if err != nil || exported.Code != http.StatusOK || exported.Header().Get("Cache-Control") != "no-store" ||
		len(archive.File) != 2 {
		t.Fatalf("certificate archive: %d %v", exported.Code, err)
	}
	for _, file := range archive.File {
		if file.Mode().Perm() != 0600 {
			t.Fatalf("exported %s permissions = %o", file.Name, file.Mode().Perm())
		}
	}
	remove := url.Values{"csrf": {token[1]}, "id": {certID}, "confirm": {"on"}}
	if rec := admin("/certificates/delete", remove, true); rec.Code != http.StatusConflict {
		t.Fatalf("deleting a referenced certificate: %d", rec.Code)
	}
	replacement := writeTestCert(t, e.Root, "*.shared.test")
	renewalChain, err := os.ReadFile(filepath.Join(certPath, "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	renewalKey, err := os.ReadFile(filepath.Join(certPath, "privkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	update := url.Values{"csrf": {token[1]}, "id": {certID}, "name": {"Replacement wildcard"},
		"chain": {string(renewalChain)}, "key": {string(renewalKey)}}
	if rec := admin("/certificates/update", update, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("replace shared certificate: %d %s", rec.Code, rec.Body.String())
	}
	probePanel(replacement)
	sharedClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = replacement
	for _, domain := range []string{"one.shared.test", "two.shared.test"} {
		response, err := sharedClient.Get("https://" + domain + ":" + strconv.Itoa(e.TLSPort) + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("%s did not serve the replacement certificate: %d", domain, response.StatusCode)
		}
		var sid string
		if err := db.QueryRow("SELECT id FROM sites WHERE domain=?", domain).Scan(&sid); err != nil {
			t.Fatal(err)
		}
		if rec := admin("/sites/delete", url.Values{"csrf": {token[1]}, "id": {sid}, "confirm": {"on"}}, true); rec.Code != http.StatusSeeOther {
			t.Fatalf("remove test site: %d", rec.Code)
		}
	}
	if rec := admin("/certificates/delete", remove, true); rec.Code != http.StatusConflict ||
		!strings.Contains(rec.Body.String(), "管理面板") {
		t.Fatalf("deletion of the panel certificate returned %d", rec.Code)
	}
	server.Close()
	panelChoice.Set("certificate_id", "")
	if rec := admin("/settings/tls", panelChoice, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("resetting the panel certificate returned %d", rec.Code)
	}
	if rec := admin("/certificates/delete", remove, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("delete unbound certificate: %d", rec.Code)
	}
	if _, err := os.Stat(certificateDirectory(e.Root, certID, "")); !os.IsNotExist(err) {
		t.Fatalf("removed certificate files are still present: %v", err)
	}
	const opsHost = "operations.test"
	settings := form("Operations", opsHost, originB.URL)
	settings.Set("max_requests", "180")
	if resp := admin("/sites/save", settings, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("publish operations site: %d", resp.Code)
	}
	var siteID int64
	if err := db.QueryRow("SELECT id FROM sites WHERE domain=?", opsHost).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(siteID, 10)
	for _, r := range []struct{ path, mode, allow string }{
		{"/observe", "observe", ""}, {"/protected", "block", ""},
		{"/protected/allow", "block", "127.0.0.1"},
	} {
		payload := url.Values{"csrf": {token[1]}, "site": {id}, "path": {r.path}, "mode": {r.mode},
			"max_requests": {"2"}, "window": {"15"}, "ban": {"30"}, "allow_ips": {r.allow}}
		if rec := admin("/protection/save", payload, true); rec.Code != http.StatusSeeOther {
			t.Fatalf("publish path policy %s: %d %s", r.path, rec.Code, rec.Body.String())
		}
	}
	for range 3 {
		request(opsHost, "/observe", http.StatusOK)
		request(opsHost, "/protected/allow", http.StatusOK)
	}
	request(opsHost, "/protected", http.StatusOK)
	request(opsHost, "/protected", http.StatusOK)
	request(opsHost, "/protected", http.StatusTooManyRequests)
	request(opsHost, "/protected-other", http.StatusOK)
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	view := admin("/security?site="+id, nil, true)
	if view.Code != http.StatusOK || !strings.Contains(view.Body.String(), "观察") || !strings.Contains(view.Body.String(), "解封") {
		t.Fatalf("missing security events: %d", view.Code)
	}
	var eventID int64
	if err := db.QueryRow("SELECT id FROM security_events WHERE site_id=? AND kind='block'", siteID).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	release := url.Values{"csrf": {token[1]}, "id": {strconv.FormatInt(eventID, 10)}}
	if resp := admin("/security/release", release, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("release path ban: %d", resp.Code)
	}
	request(opsHost, "/protected", http.StatusOK)

	budget := url.Values{"csrf": {token[1]}, "site": {id}, "quota": {"0.00000001"},
		"mode": {"block"}, "path": {"/downloads"}, "rate": {"0"}}
	if resp := admin("/traffic/save", budget, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("set traffic budget: %d", resp.Code)
	}
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	if resp := admin("/traffic?site="+id, nil, true); resp.Code != http.StatusOK || !strings.Contains(resp.Body.String(), "路径暂停") {
		t.Fatalf("active budget missing: %d %s", resp.Code, resp.Body.String())
	}
	request(opsHost, "/downloads/sample", http.StatusServiceUnavailable)
	request(opsHost, "/home", http.StatusOK)
	budget.Set("mode", "throttle")
	budget.Set("rate", "2")
	if resp := admin("/traffic/save", budget, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("set download throttling: %d", resp.Code)
	}
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	download, _ := request(opsHost, "/downloads/large", http.StatusOK)
	if len(download) != 8192 || time.Since(begin) < time.Second {
		t.Fatalf("8 KiB download at 2 KiB/s returned %d bytes in %s", len(download), time.Since(begin))
	}
	budget.Set("mode", "alert")
	if resp := admin("/traffic/save", budget, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("reset traffic budget: %d", resp.Code)
	}
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	request(opsHost, "/downloads/sample", http.StatusOK)

	budget.Set("mode", "block")
	budget.Set("quota", "0")
	if resp := admin("/traffic/save", budget, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("opt in to node budget: %d", resp.Code)
	}
	node := url.Values{"csrf": {token[1]}, "site": {"0"}, "quota": {"500"}, "bill_day": {"1"}, "prior": {"425"}}
	if resp := admin("/traffic/save", node, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("set node budget: %d", resp.Code)
	}
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	request(opsHost, "/downloads/sample", http.StatusServiceUnavailable)
	request(opsHost, "/home", http.StatusOK)
	node.Set("prior", "0")
	if resp := admin("/traffic/save", node, true); resp.Code != http.StatusSeeOther {
		t.Fatalf("clear node budget calibration: %d", resp.Code)
	}
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	request(opsHost, "/downloads/sample", http.StatusOK)

	for _, limit := range []struct{ path, perIP, shared string }{
		{"/bytes", "1", "0"}, {"/bytes/shared", "0", "1"},
	} {
		payload := url.Values{"csrf": {token[1]}, "site": {id}, "id": {"0"}, "path": {limit.path},
			"per_ip": {limit.perIP}, "shared": {limit.shared}, "minutes": {"1440"}}
		if rec := admin("/traffic/limits/save", payload, true); rec.Code != http.StatusSeeOther {
			t.Fatalf("publish byte limits: %d %s", rec.Code, rec.Body.String())
		}
	}
	if rec := admin("/traffic/limits?site="+id, nil, true); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "/bytes/shared") {
		t.Fatalf("traffic limits page missing saved rules: %d", rec.Code)
	}
	bytesRequest := func(host, path string, source net.IP) (*http.Response, int, error) {
		transport := &http.Transport{DisableKeepAlives: true}
		if source != nil {
			transport.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: source}}).DialContext
		}
		web := &http.Client{Transport: transport, Timeout: 6 * time.Second}
		req, _ := http.NewRequest(http.MethodGet, "http://"+e.HTTPListen+path, nil)
		req.Host = host
		res, err := web.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer res.Body.Close()
		n, readErr := io.Copy(io.Discard, res.Body)
		return res, int(n), readErr
	}
	for _, path := range []string{"/bytes/item", "/bytes/shared"} {
		first, n, err := bytesRequest(opsHost, path, nil)
		if err != nil || first.StatusCode != 200 || n != 600000 {
			t.Fatalf("first download for %s: %v %d %v", path, first, n, err)
		}
		_, n, err = bytesRequest(opsHost, path, nil)
		if err == nil || n > 400000 {
			t.Fatalf("over-budget stream for %s sent %d bytes without truncating: %v", path, n, err)
		}
		rejected, _, err := bytesRequest(opsHost, path, nil)
		if err != nil || rejected.StatusCode != 429 || rejected.Header.Get("Retry-After") == "" {
			t.Fatalf("exhausted path %s: %v %v", path, rejected, err)
		}
	}
	if alternate, n, err := bytesRequest(opsHost, "/bytes/item", net.ParseIP("127.0.0.2")); err != nil || alternate.StatusCode != 200 || n != 600000 {
		t.Fatalf("per-IP budget affected another IP: %v %d %v", alternate, n, err)
	}
	if alternate, _, err := bytesRequest(opsHost, "/bytes/shared", net.ParseIP("127.0.0.2")); err != nil || alternate.StatusCode != 429 {
		t.Fatalf("shared budget did not affect another IP: %v %v", alternate, err)
	}
	request(opsHost, "/home", http.StatusOK)
	if err := ops.sample(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec := admin("/security?site="+id, nil, true); !strings.Contains(rec.Body.String(), "流量超限") {
		t.Fatal("security event for byte quota was missing")
	}

	if rec := admin("/logout", url.Values{"csrf": {token[1]}}, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("logout status = %d", rec.Code)
	}
	if rec := admin("/certificates", nil, true); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?next=certificates" {
		t.Fatalf("admin session still usable after logout: status %d", rec.Code)
	}
}

func writeTestCert(t *testing.T, root, host string, aliases ...string) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     append([]string{host}, aliases...),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "tls", strings.Replace(host, "*.", "_wildcard.", 1))
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	trust := x509.NewCertPool()
	trust.AddCert(cert)
	return trust
}
