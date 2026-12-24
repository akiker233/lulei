package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const wecomWebhook = "wecom"

type alertSettings struct {
	Kind, URL, Status string
	Checked           int64
}

type alertMessage struct {
	ID      string `json:"id"`
	Event   string `json:"event"`
	Title   string `json:"title"`
	Message string `json:"message"`
}

type alerts struct {
	db     *sql.DB
	root   string
	client *http.Client
	wake   chan struct{}
	smtp   smtpSender
}

func validateWebhook(kind, raw string) error {
	u, err := url.Parse(raw)
	if len(raw) > 2048 || err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return errors.New("请输入使用 HTTPS 的 Webhook 地址")
	}
	switch kind {
	case wecomWebhook:
		query, err := url.ParseQuery(u.RawQuery)
		if !strings.EqualFold(u.Hostname(), "qyapi.weixin.qq.com") || u.EscapedPath() != "/cgi-bin/webhook/send" ||
			err != nil || len(query) != 1 || len(query["key"]) != 1 || strings.TrimSpace(query.Get("key")) == "" {
			return errors.New("请输入企业微信群机器人的完整 Webhook 地址")
		}
	case "json":
	default:
		return errors.New("请选择 Webhook 类型")
	}
	return nil
}

var privateAlertRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
}

func alertPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" {
		return false
	}
	for _, block := range privateAlertRanges {
		if block.Contains(addr) {
			return false
		}
	}
	return true
}

func dialAlertDestination(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range addresses {
		if !alertPublicIP(ip) {
			return nil, errors.New("告警服务器解析到了非公网地址")
		}
	}
	dialer := net.Dialer{Timeout: 4 * time.Second}
	for _, ip := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("无法连接告警服务器")
}

func webhookClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialAlertDestination
	return &http.Client{Timeout: 6 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func readAlerts(ctx context.Context, db *sql.DB) (alertSettings, error) {
	var s alertSettings
	err := db.QueryRowContext(ctx, "SELECT kind,url,status,checked FROM alert_settings WHERE id=1").
		Scan(&s.Kind, &s.URL, &s.Status, &s.Checked)
	if errors.Is(err, sql.ErrNoRows) {
		return alertSettings{Kind: wecomWebhook}, nil
	}
	return s, err
}

func storeAlertSettings(ctx context.Context, db *sql.DB, kind, endpoint string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO alert_settings(id,kind,url,status,checked) VALUES(1,?,?,'',0)
		ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,url=excluded.url,status='',checked=0
		WHERE alert_settings.url<>excluded.url OR alert_settings.kind<>excluded.kind`, kind, endpoint)
	if err != nil {
		return err
	}
	if changes, err := result.RowsAffected(); err != nil {
		return err
	} else if changes != 0 {
		if _, err := tx.ExecContext(ctx, "DELETE FROM alert_deliveries WHERE key NOT LIKE ?", smtpDeliveryPrefix+"%"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (a *alerts) send(ctx context.Context, s alertSettings, m alertMessage) error {
	var body any = m
	if s.Kind == wecomWebhook {
		content := "[路垒] " + m.Title + "\n" + m.Message
		const maxBytes = 1800
		if len(content) > maxBytes {
			end := maxBytes
			for !utf8.RuneStart(content[end]) {
				end--
			}
			content = content[:end] + "…"
		}
		body = map[string]any{"msgtype": "text", "text": map[string]string{"content": content}}
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(data))
	if err != nil {
		return errors.New("Webhook 地址无效")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Lulei-Event", m.Event)
	res, err := a.client.Do(req)
	if err != nil {
		return errors.New("无法连接 Webhook，请检查网络或地址")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("Webhook 返回 HTTP %d", res.StatusCode)
	}
	if s.Kind == wecomWebhook {
		var reply struct {
			Code *int `json:"errcode"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&reply) != nil || reply.Code == nil {
			return errors.New("企业微信返回的结果无法识别")
		}
		if *reply.Code != 0 {
			return fmt.Errorf("企业微信拒绝消息（错误码 %d）", *reply.Code)
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	}
	return nil
}

func (a *alerts) recordStatus(ctx context.Context, s alertSettings, status string) error {
	_, err := a.db.ExecContext(ctx, "UPDATE alert_settings SET status=?,checked=? WHERE id=1 AND kind=? AND url=?",
		status, time.Now().Unix(), s.Kind, s.URL)
	return err
}

func (a *alerts) run(ctx context.Context) {
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	var retry alertRetries
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
			retry = alertRetries{}
		case <-timer.C:
		}
		if err := a.dispatch(ctx, time.Now(), &retry); err != nil && ctx.Err() == nil {
			log.Printf("路垒告警: %v", err)
		}
		timer.Reset(time.Minute)
	}
}

type alertRetries struct {
	webhook, smtp time.Time
}

func (a *alerts) dispatch(ctx context.Context, now time.Time, retry *alertRetries) error {
	webhook, webhookErr := readAlerts(ctx, a.db)
	email, smtpErr := readSMTPSettings(ctx, a.db)
	sendWebhook := webhookErr == nil && webhook.URL != "" && !now.Before(retry.webhook)
	sendSMTP := smtpErr == nil && email.Host != "" && !now.Before(retry.smtp)
	if !sendWebhook && !sendSMTP {
		return errors.Join(webhookErr, smtpErr)
	}
	items, err := a.pending(ctx, now)
	if err != nil {
		return errors.Join(webhookErr, smtpErr, err)
	}
	if sendWebhook {
		webhookErr = a.deliverAlerts(ctx, items, "", func(message alertMessage, key string) error {
			return a.deliverWebhook(ctx, webhook, message, key, now)
		})
		if webhookErr != nil {
			retry.webhook = now.Add(5 * time.Minute)
		}
	}
	if sendSMTP {
		smtpErr = a.deliverAlerts(ctx, items, smtpDeliveryPrefix, func(message alertMessage, key string) error {
			return a.deliverSMTP(ctx, email, message, key, now)
		})
		if smtpErr != nil {
			retry.smtp = now.Add(5 * time.Minute)
		}
	}
	_, err = a.db.ExecContext(ctx, "DELETE FROM alert_deliveries WHERE sent<?", now.AddDate(0, 0, -120).Unix())
	return errors.Join(webhookErr, smtpErr, err)
}

func (a *alerts) deliverAlerts(ctx context.Context, items []alertMessage, prefix string, deliver func(alertMessage, string) error) error {
	sent := 0
	for _, m := range items {
		key := prefix + m.ID
		var delivered bool
		if err := a.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM alert_deliveries WHERE key=?)", key).Scan(&delivered); err != nil {
			return err
		}
		if delivered {
			continue
		}
		if err := deliver(m, key); err != nil {
			return err
		}
		sent++
		if sent == 8 {
			break
		}
	}
	return nil
}

func (a *alerts) deliverWebhook(ctx context.Context, s alertSettings, m alertMessage, key string, now time.Time) error {
	if err := a.send(ctx, s, m); err != nil {
		return errors.Join(err, a.recordStatus(ctx, s, err.Error()))
	}
	if _, err := a.db.ExecContext(ctx, `INSERT OR IGNORE INTO alert_deliveries(key,sent)
		SELECT ?,? WHERE EXISTS(SELECT 1 FROM alert_settings WHERE id=1 AND kind=? AND url=?)`, key, now.Unix(), s.Kind, s.URL); err != nil {
		return err
	}
	return a.recordStatus(ctx, s, "告警已送达")
}

func (a *alerts) pending(ctx context.Context, now time.Time) ([]alertMessage, error) {
	location := time.Local
	if settings, err := readRenewalSettings(ctx, a.db); err == nil {
		if selected, err := settings.location(); err == nil {
			location = selected
		}
	}
	displayNow := now.In(location)
	orders, err := listACMEOrders(ctx, a.db)
	if err != nil {
		return nil, err
	}
	sites, err := listSites(ctx, a.db)
	if err != nil {
		return nil, err
	}
	var items []alertMessage
	for _, o := range orders {
		switch o.State {
		case "dns_pending":
			items = append(items, alertMessage{fmt.Sprintf("dns:%s:%d", o.ID, o.Next), "acme_dns_pending", "证书等待手动 DNS 验证",
				o.Name + " · " + o.DomainLabel() + "\n请打开路垒证书页，添加 TXT 记录并确认验证。"})
		case "failed":
			items = append(items, alertMessage{"acme-failed:" + o.ID + ":" + now.Format(time.DateOnly), "acme_failed", "证书签发或续期失败",
				o.Name + " · " + o.DomainLabel() + "\n请在路垒证书页查看错误及下次重试时间。"})
		}
	}
	certs, err := listCertificates(ctx, a.db)
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		items = addExpiryAlert(items, displayNow, c.ID, c.Name+" · "+c.Domains, c.NotAfter)
	}
	siteNames := make(map[int64]string)
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		siteNames[s.ID] = s.Domain
		if !s.TLS || s.CertificateID != "" {
			continue
		}
		filename := filepath.Join(a.root, "tls", strings.Replace(s.Domain, "*.", "_wildcard.", 1), "fullchain.pem")
		data, err := os.ReadFile(filename)
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(data); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				items = addExpiryAlert(items, displayNow, s.Domain, s.Domain, cert.NotAfter)
			}
		}
	}
	budgets, cycle, err := readBudgets(ctx, a.db, now)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(budgets))
	for id := range budgets {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		b := budgets[id]
		name := siteNames[id]
		if id == 0 {
			name = "全机流量"
		}
		if name == "" || b.Quota <= 0 || b.Used < b.Quota*70/100 {
			continue
		}
		level := 70
		if b.Used >= b.Quota*85/100 {
			level = 85
		}
		items = append(items, alertMessage{fmt.Sprintf("budget:%d:%s:%d", id, cycle, level), "traffic_budget", "流量预算达到阈值",
			fmt.Sprintf("%s 已使用 %.2f GB / %.2f GB，达到预算的 %d%% 阈值。", name, b.UsedGB(), b.QuotaGB(), level)})
	}
	return items, nil
}

func addExpiryAlert(items []alertMessage, now time.Time, id, label string, end time.Time) []alertMessage {
	left := end.Sub(now)
	for _, days := range []int{0, 1, 3, 7, 14} {
		if left > time.Duration(days)*24*time.Hour {
			continue
		}
		title := "证书即将到期"
		if days == 0 {
			title = "证书已到期"
		}
		return append(items, alertMessage{fmt.Sprintf("expiry:%s:%d:%d", id, end.Unix(), days), "certificate_expiry", title,
			label + "\n到期时间 " + end.In(now.Location()).Format("2006-01-02 15:04 UTC-07:00")})
	}
	return items
}
