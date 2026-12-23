package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var certificateIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type certificate struct {
	ID, Name, Domains, Method string
	Generation, Brand         string
	Used                      int
	Expired                   bool
	NotAfter                  time.Time
}

func listCertificates(ctx context.Context, db *sql.DB) ([]certificate, error) {
	rows, err := db.QueryContext(ctx, `SELECT c.id, c.name, c.domains, c.expires_at,
		(SELECT count(*) FROM sites WHERE certificate_id = c.id),
		COALESCE(a.method,''),c.generation
		FROM certificates c LEFT JOIN acme_orders a ON a.id=c.id ORDER BY c.name, c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var certificates []certificate
	now := time.Now()
	for rows.Next() {
		var c certificate
		var expires int64
		if err := rows.Scan(&c.ID, &c.Name, &c.Domains, &expires, &c.Used, &c.Method, &c.Generation); err != nil {
			return nil, err
		}
		end := time.Unix(expires, 0)
		c.NotAfter = end
		c.Expired = !end.After(now)
		certificates = append(certificates, c)
	}
	return certificates, rows.Err()
}

func (c certificate) PickerLabel() string {
	name := shortLabel(c.Name, 18)
	first, rest, _ := strings.Cut(c.Domains, ",")
	if first == "" {
		return name
	}
	label := name + " · " + shortLabel(strings.TrimSpace(first), 24)
	if rest != "" {
		label += fmt.Sprintf(" 等 %d 个", strings.Count(rest, ",")+2)
	}
	return label
}

func shortLabel(value string, limit int) string {
	if chars := []rune(value); len(chars) > limit {
		return string(chars[:limit-1]) + "…"
	}
	return value
}

type certificateMaterial struct {
	Chain, Key []byte
	Leaf       *x509.Certificate
}

func parseCertificateMaterial(chain, key []byte) (certificateMaterial, error) {
	var material certificateMaterial
	var normalized bytes.Buffer
	remaining := bytes.TrimSpace(chain)
	for len(remaining) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return material, errors.New("证书链必须由 PEM 证书组成，站点证书放在第一段")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return material, errors.New("证书链包含无效证书")
		}
		_ = pem.Encode(&normalized, &pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})
		remaining = bytes.TrimSpace(rest)
	}
	pair, err := tls.X509KeyPair(normalized.Bytes(), key)
	if err != nil {
		return material, errors.New("证书和私钥无法配对，请检查 PEM 格式并提供未加密的私钥")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return material, errors.New("证书需要包含可用于站点或面板的域名或 IP 地址")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return material, errors.New("证书已过期或尚未生效")
	}
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return material, errors.New("当前私钥类型无法导入")
	}
	return certificateMaterial{
		Chain: normalized.Bytes(), Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), Leaf: leaf,
	}, nil
}

func certificateNames(leaf *x509.Certificate) string {
	names := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	return strings.Join(names, ", ")
}

func certificateBrand(root string, c certificate) string {
	data, err := os.ReadFile(filepath.Join(certificateDirectory(root, c.ID, c.Generation), "fullchain.pem"))
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	if bytes.Equal(leaf.RawSubject, leaf.RawIssuer) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil {
		return "自签名"
	}
	for _, brand := range leaf.Issuer.Organization {
		if brand = strings.TrimSpace(brand); brand != "" {
			return brand
		}
	}
	return leaf.Issuer.CommonName
}

func newCertificateID() string {
	idBytes := make([]byte, 16)
	_, _ = rand.Read(idBytes)
	return hex.EncodeToString(idBytes)
}

func certificateDirectory(root, id, generation string) string {
	return filepath.Join(root, "certificates", id, generation)
}

func siteCertificateDirectory(root string, site Site) string {
	if site.CertificateID != "" {
		return certificateDirectory(root, site.CertificateID, site.CertificateGeneration)
	}
	return filepath.Join(root, "tls", strings.Replace(site.Domain, "*.", "_wildcard.", 1))
}

func removeCertificateFiles(dir string) {
	_ = os.Remove(filepath.Join(dir, "fullchain.pem"))
	_ = os.Remove(filepath.Join(dir, "privkey.pem"))
	_ = os.Remove(dir)
}

func writeCertificate(dir string, material certificateMaterial) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	success := false
	defer func() {
		if !success {
			removeCertificateFiles(dir)
		}
	}()
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), material.Chain, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), material.Key, 0600); err != nil {
		return err
	}
	success = true
	return nil
}

func importCertificate(db *sql.DB, root, name, chain, key string) error {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > 80 {
		return errors.New("证书名称应为 1–80 个字符")
	}
	material, err := parseCertificateMaterial([]byte(chain), []byte(key))
	if err != nil {
		return err
	}
	id := newCertificateID()
	dir := certificateDirectory(root, id, "")
	if err := writeCertificate(dir, material); err != nil {
		return err
	}
	_, err = db.Exec("INSERT INTO certificates (id, name, domains, expires_at) VALUES (?, ?, ?, ?)",
		id, name, certificateNames(material.Leaf), material.Leaf.NotAfter.Unix())
	if err != nil {
		removeCertificateFiles(dir)
	}
	return err
}

func checkSiteCertificate(ctx context.Context, tx *sql.Tx, root string, s Site) error {
	if s.CertificateID == "" && (!s.TLS || s.Aliases == "") {
		return nil
	}
	if s.CertificateID != "" {
		err := tx.QueryRowContext(ctx, "SELECT generation FROM certificates WHERE id=?", s.CertificateID).Scan(&s.CertificateGeneration)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("所选证书不存在")
		}
		if err != nil {
			return err
		}
	}
	chain, err := os.ReadFile(filepath.Join(siteCertificateDirectory(root, s), "fullchain.pem"))
	if err != nil {
		return errors.New("所选证书文件无法读取")
	}
	block, _ := pem.Decode(chain)
	if block == nil {
		return errors.New("所选证书文件无效")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("所选证书文件无效")
	}
	for _, domain := range s.domains() {
		if !certificateCovers(leaf, domain) {
			return fmt.Errorf("所选证书未覆盖站点域名 %s", domain)
		}
	}
	return nil
}

func certificateCovers(leaf *x509.Certificate, domain string) bool {
	if !strings.HasPrefix(domain, "*.") {
		return leaf.VerifyHostname(domain) == nil
	}
	for _, san := range leaf.DNSNames {
		if strings.EqualFold(san, domain) {
			return true
		}
	}
	return false
}
