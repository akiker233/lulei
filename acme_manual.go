package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	legocert "github.com/go-acme/lego/v4/certificate"
	"golang.org/x/crypto/acme"
)

var errWaitingForDNS = errors.New("等待手动 DNS 验证")

type manualDNSRecord struct {
	Name          string
	Value         string
	Authorization string
}

type manualDNSOrder struct {
	URL     string
	Records []manualDNSRecord
	Expires int64
}

func (a *acmeManager) obtainManual(ctx context.Context, order acmeOrder) (*legocert.Resource, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	account, err := a.account(order)
	if err != nil {
		return nil, err
	}
	signer, ok := account.key.(crypto.Signer)
	if !ok {
		return nil, errors.New("ACME 账户密钥不可用")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if a.caRoots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: a.caRoots, MinVersion: tls.VersionTLS12}
	}
	client := &acme.Client{Key: signer, DirectoryURL: order.Directory,
		HTTPClient: &http.Client{Transport: transport, Timeout: 30 * time.Second}, UserAgent: "Lulei"}
	registration := &acme.Account{}
	if order.Email != "" {
		registration.Contact = []string{"mailto:" + order.Email}
	}
	if _, err := client.Register(ctx, registration, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	pending, err := a.readManualOrder(ctx, order.ID)
	if err != nil {
		return nil, err
	}
	names := strings.Fields(order.Domains)
	if pending.URL == "" || pending.Expires <= time.Now().Unix() {
		pending, err = beginManualOrder(ctx, client, names)
		if err != nil {
			return nil, err
		}
		if err := a.storeManualOrder(ctx, order.ID, pending); err != nil {
			return nil, err
		}
		if len(pending.Records) != 0 {
			return nil, a.waitForManualDNS(ctx, order.ID, pending.Expires, "")
		}
	}
	if err := a.verifyManualRecords(ctx, client, order.ID, pending); err != nil {
		return nil, err
	}
	current, err := client.WaitOrder(ctx, pending.URL)
	if err != nil {
		a.discardInvalidManualOrder(ctx, order.ID, err)
		return nil, err
	}
	return a.finishManualOrder(ctx, client, order.ID, pending.URL, current, names)
}

func beginManualOrder(ctx context.Context, client *acme.Client, names []string) (manualDNSOrder, error) {
	var pending manualDNSOrder
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return pending, err
	}
	expiry := order.Expires
	if expiry.IsZero() {
		expiry = time.Now().Add(24 * time.Hour)
	}
	pending.URL, pending.Expires = order.URI, expiry.Unix()
	for _, url := range order.AuthzURLs {
		auth, err := client.GetAuthorization(ctx, url)
		if err != nil {
			return pending, err
		}
		if auth.Status == acme.StatusValid {
			continue
		}
		challenge := manualDNSChallenge(auth)
		if challenge == nil {
			return pending, errors.New("ACME 服务未提供 DNS-01 验证")
		}
		txt, err := client.DNS01ChallengeRecord(challenge.Token)
		if err != nil {
			return pending, err
		}
		pending.Records = append(pending.Records, manualDNSRecord{
			Name: "_acme-challenge." + strings.TrimPrefix(auth.Identifier.Value, "*."), Value: txt, Authorization: url,
		})
	}
	return pending, nil
}

func manualDNSChallenge(auth *acme.Authorization) *acme.Challenge {
	for _, challenge := range auth.Challenges {
		if challenge.Type == "dns-01" {
			return challenge
		}
	}
	return nil
}

func (a *acmeManager) verifyManualRecords(ctx context.Context, client *acme.Client, id string, pending manualDNSOrder) error {
	type challengeToValidate struct {
		record    manualDNSRecord
		challenge *acme.Challenge
	}
	var wait []challengeToValidate
	lookup := a.lookupTXT
	if lookup == nil {
		lookup = net.DefaultResolver.LookupTXT
	}
	checked := make(map[string][]string)
	for _, record := range pending.Records {
		auth, err := client.GetAuthorization(ctx, record.Authorization)
		if err != nil {
			return err
		}
		switch auth.Status {
		case acme.StatusValid:
			continue
		case acme.StatusPending:
		default:
			_, _ = a.db.ExecContext(ctx, "DELETE FROM acme_manual_orders WHERE id=?", id)
			return fmt.Errorf("ACME 验证状态为 %s，下次重试将生成新记录", auth.Status)
		}
		challenge := manualDNSChallenge(auth)
		if challenge == nil {
			return errors.New("找不到 DNS-01 验证记录")
		}
		if challenge.Status == acme.StatusPending {
			if _, exists := checked[record.Name]; !exists {
				tick, cancel := context.WithTimeout(ctx, 6*time.Second)
				checked[record.Name], _ = lookup(tick, record.Name+".")
				cancel()
			}
			if !slices.Contains(checked[record.Name], record.Value) {
				return a.waitForManualDNS(ctx, id, pending.Expires,
					"尚未查询到 "+record.Name+" 的全部 TXT 记录，请等待 DNS 生效后再确认。")
			}
		}
		wait = append(wait, challengeToValidate{record, challenge})
	}
	for _, item := range wait {
		if item.challenge.Status == acme.StatusPending {
			if _, err := client.Accept(ctx, item.challenge); err != nil {
				return err
			}
		}
		if _, err := client.WaitAuthorization(ctx, item.record.Authorization); err != nil {
			a.discardInvalidManualOrder(ctx, id, err)
			return err
		}
	}
	return nil
}

func (a *acmeManager) manualKeyPath(id string) string {
	return filepath.Join(a.root, "acme-private", "pending-keys", id)
}

func (a *acmeManager) manualKey(id string, canCreate bool) ([]byte, error) {
	filename := a.manualKeyPath(id)
	raw, err := os.ReadFile(filename)
	if err == nil || !errors.Is(err, os.ErrNotExist) || !canCreate {
		return raw, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	raw, err = x509.MarshalPKCS8PrivateKey(key)
	if err == nil {
		err = writePrivateFile(filename, raw)
	}
	return raw, err
}

func (a *acmeManager) finishManualOrder(ctx context.Context, client *acme.Client, id, orderURL string, order *acme.Order, names []string) (*legocert.Resource, error) {
	key, err := a.manualKey(id, order.Status != acme.StatusValid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = a.db.ExecContext(ctx, "DELETE FROM acme_manual_orders WHERE id=?", id)
		}
		return nil, err
	}
	var certificates [][]byte
	if order.Status == acme.StatusValid {
		certificates, err = client.FetchCert(ctx, order.CertURL, true)
	} else {
		private, parseErr := x509.ParsePKCS8PrivateKey(key)
		if parseErr != nil {
			return nil, parseErr
		}
		csr, csrErr := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, private)
		if csrErr != nil {
			return nil, csrErr
		}
		certificates, _, err = client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
		if err != nil && ctx.Err() == nil {
			// Some CAs omit Location after accepting finalization. Resume using the saved order URL.
			current, refreshErr := client.GetOrder(ctx, orderURL)
			if refreshErr == nil && current.Status == acme.StatusProcessing {
				current, refreshErr = client.WaitOrder(ctx, orderURL)
			}
			if refreshErr == nil && current.Status == acme.StatusValid {
				certificates, err = client.FetchCert(ctx, current.CertURL, true)
			}
		}
	}
	if err != nil {
		a.discardInvalidManualOrder(ctx, id, err)
		return nil, err
	}
	resource := &legocert.Resource{PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})}
	for _, cert := range certificates {
		resource.Certificate = append(resource.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})...)
	}
	return resource, nil
}

func (a *acmeManager) readManualOrder(ctx context.Context, id string) (manualDNSOrder, error) {
	var order manualDNSOrder
	var records string
	err := a.db.QueryRowContext(ctx, "SELECT url,records,expires FROM acme_manual_orders WHERE id=?", id).Scan(&order.URL, &records, &order.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		return order, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(records), &order.Records)
	}
	return order, err
}

func (a *acmeManager) storeManualOrder(ctx context.Context, id string, order manualDNSOrder) error {
	records, err := json.Marshal(order.Records)
	if err != nil {
		return err
	}
	_, err = a.db.ExecContext(ctx, `INSERT INTO acme_manual_orders(id,url,records,expires) VALUES (?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET url=excluded.url,records=excluded.records,expires=excluded.expires`,
		id, order.URL, string(records), order.Expires)
	return err
}

func (a *acmeManager) waitForManualDNS(ctx context.Context, id string, expires int64, message string) error {
	_, err := a.db.ExecContext(ctx, "UPDATE acme_orders SET state='dns_pending',last_error=?,next_attempt=? WHERE id=?", message, expires, id)
	if err != nil {
		return err
	}
	return errWaitingForDNS
}

func (a *acmeManager) discardInvalidManualOrder(ctx context.Context, id string, err error) {
	var invalidAuth *acme.AuthorizationError
	var invalidOrder *acme.OrderError
	if errors.As(err, &invalidAuth) || errors.As(err, &invalidOrder) {
		_, _ = a.db.ExecContext(ctx, "DELETE FROM acme_manual_orders WHERE id=?", id)
	}
}
