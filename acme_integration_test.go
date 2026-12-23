package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/miekg/dns"
)

const acmeTestZone = "lulei-acme.test"

type acmeTestTXT struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Kind    string `json:"type"`
}

// A loopback-only authoritative fixture read by Pebble and written via the lego Cloudflare provider.
type acmeTestDNS struct {
	mu        sync.Mutex
	records   map[string]acmeTestTXT
	published int
}

func (d *acmeTestDNS) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	reply := new(dns.Msg)
	reply.SetReply(request)
	reply.Authoritative = true
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, q := range request.Question {
		switch q.Qtype {
		case dns.TypeA:
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A:   net.ParseIP("127.0.0.1").To4(),
			})
		case dns.TypeSOA:
			soa := &dns.SOA{Hdr: dns.RR_Header{Name: acmeTestZone + ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 1},
				Ns: "ns." + acmeTestZone + ".", Mbox: "hostmaster." + acmeTestZone + ".", Serial: 1}
			if q.Name == acmeTestZone+"." {
				reply.Answer = append(reply.Answer, soa)
			} else {
				reply.Ns = append(reply.Ns, soa)
			}
		case dns.TypeTXT:
			for _, record := range d.records {
				if dns.Fqdn(record.Name) == q.Name {
					reply.Answer = append(reply.Answer, &dns.TXT{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1},
						Txt: []string{record.Content},
					})
				}
			}
		}
	}
	_ = w.WriteMsg(reply)
}

func (d *acmeTestDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var result any
	switch {
	case r.Method == "GET" && r.URL.Path == "/zones" && r.URL.Query().Get("name") == acmeTestZone:
		result = []map[string]string{{"id": "test-zone", "name": acmeTestZone}}
	case r.Method == "POST" && r.URL.Path == "/zones/test-zone/dns_records":
		var txt acmeTestTXT
		if json.NewDecoder(r.Body).Decode(&txt) != nil || txt.Kind != "TXT" ||
			!strings.HasPrefix(txt.Name, "_acme-challenge.") || !strings.HasSuffix(strings.TrimSuffix(txt.Name, "."), acmeTestZone) {
			http.Error(w, "invalid record", 400)
			return
		}
		unquoted, err := strconv.Unquote(txt.Content)
		if err != nil {
			http.Error(w, "invalid TXT content", 400)
			return
		}
		txt.Content = unquoted
		d.published++
		id := strconv.Itoa(d.published)
		d.records[id] = txt
		result = map[string]string{"id": id, "name": txt.Name, "type": txt.Kind, "content": txt.Content}
	case r.Method == "DELETE" && strings.HasPrefix(r.URL.Path, "/zones/test-zone/dns_records/"):
		id := path.Base(r.URL.Path)
		delete(d.records, id)
		result = map[string]string{"id": id}
	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":1000,"message":"test API rejected request"}]}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
}

func TestACMEWildcardAndRenewal(t *testing.T) {
	pebble, openresty := os.Getenv("LULEI_TEST_PEBBLE"), os.Getenv("LULEI_TEST_OPENRESTY")
	if pebble == "" || openresty == "" {
		t.Skip("set LULEI_TEST_PEBBLE and LULEI_TEST_OPENRESTY for the ACME acceptance test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	fixture := &acmeTestDNS{records: make(map[string]acmeTestTXT)}
	dnsListener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dnsServer := &dns.Server{PacketConn: dnsListener, Handler: fixture}
	go func() { _ = dnsServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	tcpDNS, err := net.Listen("tcp4", dnsListener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	dnsTCPServer := &dns.Server{Listener: tcpDNS, Handler: fixture}
	go func() { _ = dnsTCPServer.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsTCPServer.Shutdown() })
	api := httptest.NewServer(fixture)
	defer api.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "acme test origin")
	}))
	defer origin.Close()
	addr := make([]string, 5)
	var ports []net.Listener
	for i := range addr {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, l)
		addr[i] = l.Addr().String()
	}
	httpPort, tlsPort, control := ports[0].Addr().(*net.TCPAddr).Port, ports[1].Addr().(*net.TCPAddr).Port, ports[2].Addr().(*net.TCPAddr).Port
	for _, l := range ports {
		_ = l.Close()
	}
	root := t.TempDir()
	trust := writeTestCert(t, root, "localhost")
	cfg := map[string]any{
		"listenAddress": addr[3], "managementListenAddress": addr[4],
		"certificate": filepath.Join(root, "tls", "localhost", "fullchain.pem"),
		"privateKey":  filepath.Join(root, "tls", "localhost", "privkey.pem"),
		"httpPort":    httpPort, "tlsPort": tlsPort, "keyAlgorithm": "ecdsa",
	}
	configBytes, _ := json.Marshal(map[string]any{"pebble": cfg})
	pebbleConfig := filepath.Join(root, "pebble.json")
	if err := os.WriteFile(pebbleConfig, configBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, pebble, "-config", pebbleConfig, "-dnsserver", dnsListener.LocalAddr().String())
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_AUTHZREUSE=0", "PEBBLE_WFE_NONCEREJECT=0")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	localhost := func(ip string) string { return "https://localhost:" + strings.Split(ip, ":")[1] }
	directory := localhost(addr[3]) + "/dir"
	apiClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust}}}
	for attempts := 0; ; attempts++ {
		res, err := apiClient.Get(directory)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if attempts == 40 {
			t.Fatalf("Pebble did not become ready: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	db, err := openDB(filepath.Join(root, "sites.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	e := &edge{binary: openresty, edgeSettings: edgeSettings{Root: root, HTTPListen: addr[0], TLSListen: addr[1],
		HTTPPort: httpPort, TLSPort: tlsPort, ControlPort: control}}
	if err := e.start(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.signal("quit"); <-e.done })
	a := &acmeManager{db: db, root: root, directory: directory, caRoots: trust, dnsAPI: api.URL, wake: make(chan struct{}, 1),
		dnsOptions: []dns01.ChallengeOption{dns01.AddRecursiveNameservers([]string{dnsListener.LocalAddr().String()}),
			dns01.DisableAuthoritativeNssPropagationRequirement(), dns01.RecursiveNSsPropagationRequirement()}}
	p := &panel{db: db, edge: e, acme: a}
	a.publish = p.change
	if err := writePrivateFile(a.dnsPath("cloudflare"), []byte("test-token")); err != nil {
		t.Fatal(err)
	}
	process := func(id, state string) {
		t.Helper()
		if ok, err := a.processDue(ctx); !ok || err != nil {
			t.Fatalf("run ACME job: %v, %v", ok, err)
		}
		var got, problem string
		if err := db.QueryRow("SELECT state,last_error FROM acme_orders WHERE id=?", id).Scan(&got, &problem); err != nil || got != state {
			t.Fatalf("ACME job state %q, want %q: %s (%v)", got, state, problem, err)
		}
	}
	queue := func(method, domain string) string {
		t.Helper()
		name := "Test " + method
		if err := a.queue(ctx, acmeOrder{Name: name, Email: "test@example.org", Method: method, Domains: domain}); err != nil {
			t.Fatal(err)
		}
		var id string
		if err := db.QueryRow("SELECT id FROM acme_orders WHERE name=?", name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	wildcard := queue("cloudflare", acmeTestZone+"\n*."+acmeTestZone)
	process(wildcard, "ready")
	plain := queue("http", "webroot."+acmeTestZone)
	process(plain, "ready")
	fixture.mu.Lock()
	if fixture.published < 1 || len(fixture.records) != 0 {
		t.Errorf("DNS challenge was not created and cleaned")
	}
	fixture.mu.Unlock()
	t.Log("issued a wildcard via verified DNS-01 and an ordinary certificate via HTTP-01")

	hosts := []string{"one." + acmeTestZone, "two." + acmeTestZone}
	if err := p.change(func(ctx context.Context, tx *sql.Tx) error {
		for _, host := range hosts {
			site := Site{Name: host, Domain: host, Origin: origin.URL, Enabled: true, TLS: true,
				CertificateID: wildcard, MaxRequests: 100, Window: 10, Ban: 10}
			if err := putSite(ctx, tx, site); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	issuerResponse, err := apiClient.Get(localhost(addr[4]) + "/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := io.ReadAll(issuerResponse.Body)
	_ = issuerResponse.Body.Close()
	issuer := x509.NewCertPool()
	if err != nil || issuerResponse.StatusCode != 200 || !issuer.AppendCertsFromPEM(rootPEM) {
		t.Fatal("could not load Pebble issuer trust root")
	}
	serials := func() []string {
		t.Helper()
		var ids []string
		for _, host := range hosts {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr[1],
				&tls.Config{ServerName: host, RootCAs: issuer, MinVersion: tls.VersionTLS12})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, conn.ConnectionState().PeerCertificates[0].SerialNumber.String())
			_ = conn.Close()
		}
		return ids
	}
	due := func() {
		t.Helper()
		if _, err := db.Exec("UPDATE acme_orders SET next_attempt=0 WHERE id=?", wildcard); err != nil {
			t.Fatal(err)
		}
	}
	before := serials()
	due()
	process(wildcard, "ready")
	var generation string
	if err := db.QueryRow("SELECT generation FROM certificates WHERE id=?", wildcard).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	nextPEM, err := os.ReadFile(filepath.Join(certificateDirectory(root, wildcard, generation), "fullchain.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(nextPEM)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	expected := leaf.SerialNumber.String()
	var after []string
	for attempts := 0; attempts < 25; attempts++ {
		after = serials()
		if after[0] == expected && after[1] == expected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if before[0] != before[1] || after[0] != expected || after[1] != expected || before[0] == expected {
		t.Fatalf("certificate switch: before %v, after %v, expected %s", before, after, expected)
	}

	a.lookupTXT = func(ctx context.Context, name string) ([]string, error) {
		query := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
		result, _, err := new(dns.Client).ExchangeContext(ctx, query, dnsListener.LocalAddr().String())
		if err != nil {
			return nil, err
		}
		var values []string
		for _, answer := range result.Answer {
			if txt, ok := answer.(*dns.TXT); ok {
				values = append(values, strings.Join(txt.Txt, ""))
			}
		}
		return values, nil
	}
	manualDomain := "manual." + acmeTestZone
	manual := queue("manual", manualDomain+"\n*."+manualDomain)
	process(manual, "dns_pending")
	next := func(id string) int64 {
		t.Helper()
		var timestamp int64
		if err := db.QueryRow("SELECT next_attempt FROM acme_orders WHERE id=?", id).Scan(&timestamp); err != nil {
			t.Fatal(err)
		}
		return timestamp
	}
	pendingTime := next(manual)
	schedule := renewalSettings{TimeZone: "Asia/Shanghai", Clock: "02:30", LeadDays: 7}
	if err := a.saveRenewalSettings(ctx, schedule); err != nil {
		t.Fatal(err)
	}
	zone, err := schedule.location()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{wildcard, plain} {
		if got := time.Unix(next(id), 0).In(zone).Format("15:04"); got != schedule.Clock {
			t.Fatalf("ready certificate renewal time = %s, want %s", got, schedule.Clock)
		}
	}
	if next(manual) != pendingTime {
		t.Fatal("saving the renewal schedule moved a pending DNS verification")
	}
	listed, err := listACMEOrders(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	var records []manualDNSRecord
	for _, order := range listed {
		if order.ID == manual {
			records = order.Records
		}
	}
	if len(records) != 2 || records[0].Name != "_acme-challenge."+manualDomain ||
		records[0].Name != records[1].Name || records[0].Value == records[1].Value {
		t.Fatalf("expected two distinct TXT values with the same record name, got %+v", records)
	}
	view := httptest.NewRecorder()
	p.certificates(view, httptest.NewRequest(http.MethodGet, "/certificates", nil))
	if body := view.Body.String(); view.Code != http.StatusOK || !strings.Contains(body, "等待添加 TXT") ||
		!strings.Contains(body, records[0].Value) || !strings.Contains(body, records[1].Value) {
		t.Fatal("the certificate page did not show both pending TXT values")
	}
	confirm := func() {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/certificates/acme/confirm-dns", nil)
		req.PostForm = url.Values{"id": {manual}}
		rec := httptest.NewRecorder()
		p.confirmACMEDNS(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("confirm DNS: %d %s", rec.Code, rec.Body.String())
		}
	}
	publishTXT := func(record manualDNSRecord) {
		fixture.mu.Lock()
		defer fixture.mu.Unlock()
		fixture.records[record.Value] = acmeTestTXT{Name: record.Name, Content: record.Value, Kind: "TXT"}
	}
	publishTXT(records[0])
	confirm()
	process(manual, "dns_pending")
	pending, err := a.readManualOrder(ctx, manual)
	if err != nil || !slices.Equal(pending.Records, records) {
		t.Fatalf("early confirmation changed the pending TXT records: %v", err)
	}
	publishTXT(records[1])
	confirm()
	process(manual, "ready")
	var manualNames, manualGeneration string
	if err := db.QueryRow("SELECT domains,generation FROM certificates WHERE id=?", manual).Scan(&manualNames, &manualGeneration); err != nil {
		t.Fatal(err)
	}
	if names := strings.Split(manualNames, ", "); !slices.Contains(names, manualDomain) || !slices.Contains(names, "*."+manualDomain) {
		t.Fatalf("unexpected manual certificate names: %s", manualNames)
	}
	if _, err := db.Exec("UPDATE acme_orders SET next_attempt=0 WHERE id=?", manual); err != nil {
		t.Fatal(err)
	}
	process(manual, "dns_pending")
	pending, err = a.readManualOrder(ctx, manual)
	if err != nil || len(pending.Records) != 2 || slices.Equal(pending.Records, records) {
		t.Fatalf("manual renewal did not generate new TXT records: %v", err)
	}
	var activeManualGeneration string
	if err := db.QueryRow("SELECT generation FROM certificates WHERE id=?", manual).Scan(&activeManualGeneration); err != nil || activeManualGeneration != manualGeneration {
		t.Fatalf("waiting for manual renewal changed the active certificate: %v", err)
	}
	for _, record := range pending.Records {
		publishTXT(record)
	}
	confirm()
	process(manual, "ready")
	if err := db.QueryRow("SELECT generation FROM certificates WHERE id=?", manual).Scan(&activeManualGeneration); err != nil || activeManualGeneration == manualGeneration {
		t.Fatalf("manual renewal did not publish a new certificate: %v", err)
	}
	t.Log("issued and renewed an apex and wildcard via manual DNS-01, preserving the old certificate while awaiting DNS")

	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	due()
	process(wildcard, "failed")
	if failed := serials(); failed[0] != after[0] || failed[1] != after[1] {
		t.Fatal("failed renewal changed the active certificate")
	}
	t.Log("renewed one certificate across two live HTTPS sites; failed renewal kept the prior certificate")
}
