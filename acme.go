package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	legocert "github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
)

func migrateACME(tx *sql.Tx) error {
	var columns int
	if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('certificates') WHERE name='generation'").Scan(&columns); err != nil {
		return err
	}
	if columns == 0 {
		if _, err := tx.Exec("ALTER TABLE certificates ADD COLUMN generation TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS acme_orders (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, domains TEXT NOT NULL, email TEXT NOT NULL,
		method TEXT NOT NULL, directory TEXT NOT NULL, state TEXT NOT NULL, last_error TEXT NOT NULL,
		next_attempt INTEGER NOT NULL, last_attempt INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS acme_manual_orders (
		id TEXT PRIMARY KEY, url TEXT NOT NULL, records TEXT NOT NULL, expires INTEGER NOT NULL
	)`)
	return err
}

type acmeOrder struct {
	ID, Name, Domains, Email, Method, Directory, State, LastError string
	Next, Last, Failures, Expires                                 int64
	Records                                                       []manualDNSRecord
}

func (o acmeOrder) NextLabel() string   { return time.Unix(o.Next, 0).Local().Format("2006-01-02 15:04") }
func (o acmeOrder) DomainLabel() string { return strings.ReplaceAll(o.Domains, "\n", ", ") }
func (o acmeOrder) IsTest() bool        { return o.Directory != lego.LEDirectoryProduction }

type acmeManager struct {
	db         *sql.DB
	root       string
	directory  string
	tokenFile  string
	wake       chan struct{}
	publish    func(func(context.Context, *sql.Tx) error) error
	caRoots    *x509.CertPool
	dnsAPI     string
	dnsOptions []dns01.ChallengeOption
	lookupTXT  func(context.Context, string) ([]string, error)
}

func newACMEManager(db *sql.DB, root string) (*acmeManager, error) {
	a := &acmeManager{db: db, root: root, directory: env("LULEI_ACME_DIRECTORY", lego.LEDirectoryProduction),
		tokenFile: os.Getenv("LULEI_ACME_CLOUDFLARE_TOKEN_FILE"), wake: make(chan struct{}, 1)}
	if caFile := os.Getenv("LULEI_ACME_CA_FILE"); caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		cert, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(cert) {
			return nil, errors.New("ACME CA 证书文件无效")
		}
		a.caRoots = roots
	}
	return a, nil
}

func validateACMEOrder(order *acmeOrder) error {
	order.Name = strings.TrimSpace(order.Name)
	order.Email = strings.TrimSpace(order.Email)
	address, err := mail.ParseAddress(order.Email)
	if err != nil || address.Address != order.Email || len(order.Email) > 254 {
		return errors.New("请输入有效的 ACME 联系邮箱")
	}
	if order.Name == "" || len([]rune(order.Name)) > 80 {
		return errors.New("证书名称应为 1–80 个字符")
	}
	if order.Method != "cloudflare" && order.Method != "http" && order.Method != "manual" {
		return errors.New("请选择验证方式")
	}
	var names []string
	seen := make(map[string]bool)
	for _, item := range strings.Fields(strings.ReplaceAll(order.Domains, ",", " ")) {
		name := strings.ToLower(strings.TrimSuffix(item, "."))
		domain := strings.TrimPrefix(name, "*.")
		if !validDomain(domain) || !strings.Contains(domain, ".") || net.ParseIP(domain) != nil {
			return errors.New("请输入完整域名或形如 *.example.com 的通配域名")
		}
		if order.Method == "http" && domain != name {
			return errors.New("通配符证书需要使用 DNS-01")
		}
		if !seen[name] {
			names = append(names, name)
			seen[name] = true
		}
	}
	if len(names) == 0 || len(names) > 100 {
		return errors.New("每张证书需要 1–100 个域名")
	}
	order.Domains = strings.Join(names, "\n")
	return nil
}

func (a *acmeManager) queue(ctx context.Context, order acmeOrder, token string) error {
	if err := validateACMEOrder(&order); err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if order.Method == "cloudflare" && token == "" && a.tokenFile == "" {
		return errors.New("请输入 Cloudflare DNS API Token")
	}
	order.ID = newCertificateID()
	if order.Method == "cloudflare" && token != "" {
		if err := a.writeToken(order.ID, token); err != nil {
			return err
		}
	}
	_, err := a.db.ExecContext(ctx, `INSERT INTO acme_orders(id,name,domains,email,method,directory,state,last_error,next_attempt)
		VALUES (?,?,?,?,?,?,'queued','',?)`, order.ID, order.Name, order.Domains, order.Email, order.Method, a.directory, time.Now().Unix())
	if err != nil {
		_ = os.Remove(a.orderTokenPath(order.ID))
		return err
	}
	a.notify()
	return nil
}

func (a *acmeManager) notify() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *acmeManager) orderTokenPath(id string) string {
	return filepath.Join(a.root, "acme-private", "tokens", id)
}

func (a *acmeManager) writeToken(id, token string) error {
	if len(token) > 512 || strings.ContainsAny(token, " \t\r\n") {
		return errors.New("DNS API Token 格式无效")
	}
	return writePrivateFile(a.orderTokenPath(id), []byte(token))
}

func (a *acmeManager) readToken(id string) (string, error) {
	data, err := os.ReadFile(a.orderTokenPath(id))
	if errors.Is(err, os.ErrNotExist) && a.tokenFile != "" {
		data, err = os.ReadFile(a.tokenFile)
	}
	if err != nil || strings.TrimSpace(string(data)) == "" {
		return "", errors.New("Cloudflare DNS API Token 无法读取")
	}
	return strings.TrimSpace(string(data)), nil
}

func writePrivateFile(filename string, data []byte) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".write-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), filename)
}

type acmeAccount struct {
	email string
	key   crypto.PrivateKey
}

func (a acmeAccount) GetEmail() string                        { return a.email }
func (a acmeAccount) GetPrivateKey() crypto.PrivateKey        { return a.key }
func (a acmeAccount) GetRegistration() *registration.Resource { return nil }

func (a *acmeManager) account(order acmeOrder) (acmeAccount, error) {
	sum := sha256.Sum256([]byte(order.Directory + "\x00" + order.Email))
	filename := filepath.Join(a.root, "acme-private", "accounts", hex.EncodeToString(sum[:])+".key")
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		key, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return acmeAccount{}, genErr
		}
		data, err := x509.MarshalPKCS8PrivateKey(key)
		if err == nil {
			err = writePrivateFile(filename, data)
		}
		return acmeAccount{email: order.Email, key: key}, err
	}
	if err != nil {
		return acmeAccount{}, err
	}
	key, err := x509.ParsePKCS8PrivateKey(data)
	return acmeAccount{email: order.Email, key: key}, err
}

func (a *acmeManager) run(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		for ctx.Err() == nil {
			worked, err := a.processDue(ctx)
			if err != nil && ctx.Err() == nil {
				log.Printf("ACME 任务调度: %v", err)
			}
			if !worked || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-ticker.C:
		}
	}
}

func (a *acmeManager) processDue(ctx context.Context) (bool, error) {
	var o acmeOrder
	now := time.Now()
	if err := a.db.QueryRowContext(ctx, `SELECT id,name,domains,email,method,directory,failures FROM acme_orders
		WHERE next_attempt<=? ORDER BY next_attempt,id LIMIT 1`, now.Unix()).Scan(
		&o.ID, &o.Name, &o.Domains, &o.Email, &o.Method, &o.Directory, &o.Failures); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	claimed, err := a.db.ExecContext(ctx, "UPDATE acme_orders SET state='running',last_attempt=?,next_attempt=? WHERE id=? AND next_attempt<=?",
		now.Unix(), now.Add(15*time.Minute).Unix(), o.ID, now.Unix())
	if err != nil {
		return false, err
	}
	if count, err := claimed.RowsAffected(); err != nil || count == 0 {
		return err == nil, err
	}
	if err := a.db.QueryRowContext(ctx, "SELECT name FROM acme_orders WHERE id=?", o.ID).Scan(&o.Name); err != nil {
		return false, err
	}
	if err := a.issueAndPublish(ctx, o); err != nil {
		if errors.Is(err, errWaitingForDNS) {
			return true, nil
		}
		if ctx.Err() != nil {
			return true, ctx.Err()
		}
		delay := 15 * time.Minute * time.Duration(1<<min(o.Failures, 6))
		message := []rune(err.Error())
		if len(message) > 600 {
			message = message[:600]
		}
		_, err = a.db.ExecContext(ctx, `UPDATE acme_orders SET state='failed',last_error=?,failures=failures+1,next_attempt=?
			WHERE id=?`, string(message), time.Now().Add(delay).Unix(), o.ID)
		return true, err
	}
	return true, nil
}

func (a *acmeManager) issueAndPublish(ctx context.Context, order acmeOrder) error {
	var generation string
	err := a.db.QueryRowContext(ctx, "SELECT generation FROM certificates WHERE id=?", order.ID).Scan(&generation)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var resource *legocert.Resource
	if order.Method == "manual" {
		resource, err = a.obtainManual(ctx, order)
	} else {
		resource, err = a.obtain(ctx, order, generation)
	}
	if err != nil {
		return err
	}
	material, err := parseCertificateMaterial(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(order.Domains) {
		if !certificateCovers(material.Leaf, name) {
			return errors.New("签发结果未覆盖请求中的全部域名")
		}
	}
	version := newCertificateID()
	dir := certificateDirectory(a.root, order.ID, version)
	if err := writeCertificate(dir, material); err != nil {
		return err
	}
	renewAt := renewalDate(material.Leaf, time.Now())
	err = a.publish(func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO certificates(id,name,domains,expires_at,generation) VALUES (?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET domains=excluded.domains,expires_at=excluded.expires_at,generation=excluded.generation`,
			order.ID, order.Name, strings.Join(material.Leaf.DNSNames, ", "), material.Leaf.NotAfter.Unix(), version)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE acme_orders SET state='ready',last_error='',failures=0,next_attempt=? WHERE id=?`,
			renewAt.Unix(), order.ID)
		if err != nil || order.Method != "manual" {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM acme_manual_orders WHERE id=?", order.ID)
		return err
	})
	if err != nil {
		removeCertificateFiles(dir)
		return fmt.Errorf("证书已签发，但发布失败: %w", err)
	}
	if order.Method == "manual" {
		_ = os.Remove(a.manualKeyPath(order.ID))
	}
	entries, _ := os.ReadDir(certificateDirectory(a.root, order.ID, ""))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() && certificateIDPattern.MatchString(name) && name != version && name != generation {
			removeCertificateFiles(certificateDirectory(a.root, order.ID, name))
		}
	}
	return nil
}

func renewalDate(leaf *x509.Certificate, now time.Time) time.Time {
	lead := min(30*24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore)/3)
	return maxTime(leaf.NotAfter.Add(-lead), now.Add(time.Minute))
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func (a *acmeManager) obtain(ctx context.Context, order acmeOrder, generation string) (*legocert.Resource, error) {
	account, err := a.account(order)
	if err != nil {
		return nil, fmt.Errorf("ACME 账户: %w", err)
	}
	config := lego.NewConfig(account)
	config.CADirURL = order.Directory
	config.UserAgent = "Lulei"
	if a.caRoots != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{RootCAs: a.caRoots, MinVersion: tls.VersionTLS12}
		config.HTTPClient.Transport = transport
		defer transport.CloseIdleConnections()
	}
	client, err := lego.NewClient(config)
	if err != nil {
		return nil, err
	}
	var token string
	if order.Method == "cloudflare" {
		token, err = a.readToken(order.ID)
		if err != nil {
			return nil, err
		}
		cf := cloudflare.NewDefaultConfig()
		cf.AuthToken = token
		cf.BaseURL = a.dnsAPI
		provider, err := cloudflare.NewDNSProviderConfig(cf)
		if err != nil {
			return nil, hideToken(err, token)
		}
		err = client.Challenge.SetDNS01Provider(provider, a.dnsOptions...)
	} else {
		provider, providerErr := webroot.NewHTTPProvider(filepath.Join(a.root, "acme"))
		if providerErr != nil {
			return nil, providerErr
		}
		err = client.Challenge.SetHTTP01Provider(provider)
	}
	if err != nil {
		return nil, hideToken(err, token)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true}); err != nil {
		return nil, hideToken(err, token)
	}
	var resource *legocert.Resource
	if generation == "" {
		resource, err = client.Certificate.Obtain(legocert.ObtainRequest{Domains: strings.Fields(order.Domains), Bundle: true})
	} else {
		chain, err := os.ReadFile(filepath.Join(certificateDirectory(a.root, order.ID, generation), "fullchain.pem"))
		if err != nil {
			return nil, err
		}
		resource, err = client.Certificate.RenewWithOptions(
			legocert.Resource{Domain: strings.Fields(order.Domains)[0], Certificate: chain}, &legocert.RenewOptions{Bundle: true})
		return resource, hideToken(err, token)
	}
	return resource, hideToken(err, token)
}

func hideToken(err error, token string) error {
	if err != nil && token != "" {
		return errors.New(strings.ReplaceAll(err.Error(), token, "[已隐藏]"))
	}
	return err
}
