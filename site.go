package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

type Site struct {
	ID                         int64
	Name, Domain, Origin       string
	Aliases                    string
	Enabled, TLS, PreserveHost bool
	MaxRequests, Window, Ban   int
	Connections, DownloadKiB   int
	CachePrefix                string
	StaticRoot                 string
	CertificateID              string
	CertificateGeneration      string
	PathRules                  []pathRule
	TrafficLimits              []trafficLimit
}

var (
	domainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	cachePath   = regexp.MustCompile(`^/(?:[A-Za-z0-9_-]+/)+$`)
)

func validDomain(value string) bool {
	if len(value) > 253 || value == "" {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !domainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (s Site) domains() []string {
	return append([]string{s.Domain}, strings.Fields(s.Aliases)...)
}

func (s Site) matchesHost(host string) bool {
	label, suffix, ok := strings.Cut(host, ".")
	for _, domain := range s.domains() {
		if domain == host || strings.HasPrefix(domain, "*.") && ok &&
			domainLabel.MatchString(label) && suffix == domain[2:] {
			return true
		}
	}
	return false
}

func normalizeSiteDomain(input string) (string, error) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(input), "."))
	suffix := strings.TrimPrefix(domain, "*.")
	if !validDomain(suffix) || !strings.Contains(suffix, ".") || net.ParseIP(suffix) != nil {
		return "", fmt.Errorf("域名 %q 无效，请填写完整域名或一级通配域名", input)
	}
	return domain, nil
}

func (s *Site) validate() error {
	s.Name = strings.TrimSpace(s.Name)

	s.Origin = strings.TrimSpace(s.Origin)
	s.CachePrefix = strings.TrimSpace(s.CachePrefix)
	s.StaticRoot = strings.TrimSpace(s.StaticRoot)
	if s.Name == "" || len([]rune(s.Name)) > 80 {
		return errors.New("站点名称应为 1–80 个字符")
	}
	if strings.TrimSpace(s.Domain) == "" {
		return errors.New("请在第一行填写主域名")
	}
	primary, err := normalizeSiteDomain(s.Domain)
	if err != nil {
		return err
	}
	seen := map[string]bool{primary: true}
	var aliases []string
	for _, input := range strings.Fields(strings.NewReplacer(",", " ", "，", " ").Replace(s.Aliases)) {
		domain, err := normalizeSiteDomain(input)
		if err != nil {
			return err
		}
		if !seen[domain] {
			aliases = append(aliases, domain)
			seen[domain] = true
		}
	}
	if len(seen) > 32 {
		return errors.New("每个站点最多配置 32 个域名")
	}
	s.Domain, s.Aliases = primary, strings.Join(aliases, "\n")
	if (s.StaticRoot == "") == (s.Origin == "") {
		return errors.New("源站地址与静态目录只能填写一项")
	}
	if s.CertificateID != "" && !certificateIDPattern.MatchString(s.CertificateID) {
		return errors.New("证书编号无效")
	}
	if s.MaxRequests < 10 || s.MaxRequests > 100000 || s.Window < 1 || s.Window > 300 ||
		s.Ban < 5 || s.Ban > 86400 || s.Connections < 0 || s.Connections > 1000 ||
		s.DownloadKiB < 0 || s.DownloadKiB > 102400 {
		return errors.New("请检查封禁阈值、统计窗口、封禁时间、并发数和下载限速")
	}
	if s.StaticRoot != "" {
		if !filepath.IsAbs(s.StaticRoot) || strings.ContainsAny(s.StaticRoot, "\"$\r\n\x00") {
			return errors.New("请填写有效的静态目录绝对路径")
		}
		if s.CachePrefix != "" {
			return errors.New("静态目录直接提供文件，请清空源站缓存路径")
		}
		s.StaticRoot = filepath.Clean(s.StaticRoot)
		return nil
	}
	upstream, err := url.Parse(s.Origin)
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") ||
		upstream.User != nil || upstream.Opaque != "" || upstream.RawQuery != "" ||
		upstream.ForceQuery || strings.Contains(s.Origin, "#") ||
		(upstream.Path != "" && upstream.Path != "/") || upstream.RawPath != "" ||
		strings.HasSuffix(upstream.Host, ":") {
		return errors.New("源站应为 HTTP 或 HTTPS 地址，可带端口，例如 http://127.0.0.1:3000")
	}
	host := strings.ToLower(upstream.Hostname())
	if net.ParseIP(host) == nil && !validDomain(host) {
		return errors.New("源站主机名无效")
	}
	if s.matchesHost(host) {
		return errors.New("源站应使用单独的主机名或 IP")
	}
	port := upstream.Port()
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return errors.New("源站端口无效")
		}
		host = net.JoinHostPort(host, strconv.Itoa(number))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	s.Origin = upstream.Scheme + "://" + host
	if s.CachePrefix != "" && !cachePath.MatchString(s.CachePrefix) {
		return errors.New("缓存路径应是以 / 结尾的公开目录，例如 /assets/")
	}
	return nil
}

func openDB(filename string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", filename)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := migrateSites(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func migrateSites(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`CREATE TABLE IF NOT EXISTS sites (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL, domain TEXT NOT NULL UNIQUE, origin TEXT NOT NULL,
		enabled BOOLEAN NOT NULL, tls BOOLEAN NOT NULL, preserve_host BOOLEAN NOT NULL,
		max_requests INTEGER NOT NULL, window INTEGER NOT NULL, ban INTEGER NOT NULL,
		connections INTEGER NOT NULL, download_kib INTEGER NOT NULL, cache_prefix TEXT NOT NULL,
		static_root TEXT NOT NULL DEFAULT '', certificate_id TEXT NOT NULL DEFAULT ''
	)`)
	if err != nil {
		return err
	}
	for _, column := range []string{"static_root", "certificate_id", "aliases"} {
		var columns int
		if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('sites') WHERE name=?", column).Scan(&columns); err != nil {
			return err
		}
		if columns == 0 {
			if _, err := tx.Exec("ALTER TABLE sites ADD COLUMN " + column + " TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS certificates (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, domains TEXT NOT NULL, expires_at INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	if err := migrateOperations(tx); err != nil {
		return err
	}
	if err := migrateACME(tx); err != nil {
		return err
	}
	if _, err := tx.Exec("CREATE TABLE IF NOT EXISTS panel_tls (id INTEGER PRIMARY KEY CHECK(id=1), host TEXT NOT NULL, certificate_id TEXT NOT NULL)"); err != nil {
		return err
	}
	return tx.Commit()
}

type siteReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func listSites(ctx context.Context, conn siteReader) ([]Site, error) {
	rows, err := conn.QueryContext(ctx, `SELECT id, name, domain, origin, enabled, tls, preserve_host,
		max_requests, window, ban, connections, download_kib, cache_prefix, static_root, certificate_id, aliases,
		COALESCE((SELECT generation FROM certificates WHERE id=sites.certificate_id), '') FROM sites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sites []Site
	for rows.Next() {
		var s Site
		err := rows.Scan(&s.ID, &s.Name, &s.Domain, &s.Origin, &s.Enabled, &s.TLS,
			&s.PreserveHost, &s.MaxRequests, &s.Window, &s.Ban, &s.Connections, &s.DownloadKiB, &s.CachePrefix, &s.StaticRoot, &s.CertificateID, &s.Aliases, &s.CertificateGeneration)
		if err != nil {
			return nil, err
		}
		sites = append(sites, s)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	rules, err := listPathRules(ctx, conn)
	if err != nil {
		return nil, err
	}
	bySite := make(map[int64][]pathRule)
	for _, rule := range rules {
		bySite[rule.Site] = append(bySite[rule.Site], rule)
	}
	limits, err := listTrafficLimits(ctx, conn)
	if err != nil {
		return nil, err
	}
	for i := range sites {
		sites[i].PathRules = bySite[sites[i].ID]
		sites[i].TrafficLimits = limits[sites[i].ID]
	}
	return sites, nil
}

func putSite(ctx context.Context, tx *sql.Tx, s Site) error {
	wanted := make(map[string]bool)
	for _, domain := range s.domains() {
		wanted[domain] = true
	}
	rows, err := tx.QueryContext(ctx, "SELECT name,domain,aliases FROM sites WHERE id<>?", s.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var other Site
		if err := rows.Scan(&other.Name, &other.Domain, &other.Aliases); err != nil {
			_ = rows.Close()
			return err
		}
		for _, domain := range other.domains() {
			if wanted[domain] {
				_ = rows.Close()
				return fmt.Errorf("域名 %s 已由站点 %s 使用", domain, other.Name)
			}
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	args := []any{s.Name, s.Domain, s.Origin, s.Enabled, s.TLS, s.PreserveHost,
		s.MaxRequests, s.Window, s.Ban, s.Connections, s.DownloadKiB, s.CachePrefix, s.StaticRoot, s.CertificateID, s.Aliases}
	if s.ID == 0 {
		_, err := tx.ExecContext(ctx, `INSERT INTO sites
			(name, domain, origin, enabled, tls, preserve_host, max_requests, window, ban, connections, download_kib, cache_prefix, static_root, certificate_id, aliases)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, args...)
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE sites SET name=?, domain=?, origin=?, enabled=?, tls=?,
		preserve_host=?, max_requests=?, window=?, ban=?, connections=?, download_kib=?, cache_prefix=?, static_root=?, certificate_id=?, aliases=? WHERE id=?`,
		append(args, s.ID)...)
	return requireSite(result, err)
}

func requireSite(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("找不到站点")
	}
	return nil
}
