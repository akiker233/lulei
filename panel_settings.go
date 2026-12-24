package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type panelTLSSelection struct {
	Host, CertificateID string
}

type panelRuntime struct {
	username                                string
	active                                  panelTLSSelection
	https                                   bool
	public                                  bool
	fallbackHost, fallbackCert, fallbackKey string
}

type panelSettingsView struct {
	Selection, Active panelTLSSelection
	Username          string
	HTTPS, Pending    bool
	Schedule          renewalSettings
	DNS               panelDNSView
	Alert             panelAlertView
	SMTP              panelSMTPView
}

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func readPanelTLS(ctx context.Context, db queryRower) (panelTLSSelection, error) {
	var selection panelTLSSelection
	err := db.QueryRowContext(ctx, "SELECT host,certificate_id FROM panel_tls WHERE id=1").
		Scan(&selection.Host, &selection.CertificateID)
	if errors.Is(err, sql.ErrNoRows) {
		return selection, nil
	}
	return selection, err
}

func validPanelHost(host string) bool {
	return net.ParseIP(host) != nil || validDomain(host)
}

func (p *panelRuntime) defaultTLS() (*tls.Config, error) {
	if p.fallbackHost != "" && !validPanelHost(p.fallbackHost) {
		return nil, errors.New("LULEI_ADMIN_HOST 需要填写面板 IP 或域名，不带端口")
	}
	if p.public && (p.fallbackHost == "" || p.fallbackCert == "" || p.fallbackKey == "") {
		return nil, errors.New("对外监听需要设置面板地址、证书和私钥")
	}
	if (p.fallbackCert == "") != (p.fallbackKey == "") {
		return nil, errors.New("管理面板的 TLS 证书和私钥必须一起设置")
	}
	if p.fallbackCert == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(p.fallbackCert, p.fallbackKey)
	if err != nil {
		return nil, fmt.Errorf("读取服务配置中的面板证书: %w", err)
	}
	if p.fallbackHost != "" && cert.Leaf.VerifyHostname(p.fallbackHost) != nil {
		return nil, errors.New("服务配置中的面板证书与访问地址不匹配")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

func readPanelKeyPair(root string, selection panelTLSSelection, generation string) (*tls.Certificate, error) {
	if !certificateIDPattern.MatchString(selection.CertificateID) ||
		(generation != "" && !certificateIDPattern.MatchString(generation)) {
		return nil, errors.New("证书编号无效")
	}
	dir := certificateDirectory(root, selection.CertificateID, generation)
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"))
	if err != nil {
		return nil, errors.New("无法读取所选证书和私钥")
	}
	if err := cert.Leaf.VerifyHostname(selection.Host); err != nil {
		return nil, errors.New("所选证书未覆盖面板访问地址")
	}
	return &cert, nil
}

func (p *panelRuntime) startTLS(ctx context.Context, db *sql.DB, root string) (*tls.Config, error) {
	selected, err := readPanelTLS(ctx, db)
	if err != nil {
		return nil, err
	}
	if selected.CertificateID != "" {
		var generation string
		err := db.QueryRowContext(ctx, "SELECT generation FROM certificates WHERE id=?", selected.CertificateID).Scan(&generation)
		if err == nil {
			var current *tls.Certificate
			current, err = readPanelKeyPair(root, selected, generation)
			if err == nil {
				p.active, p.https = selected, true
				var lock sync.Mutex
				return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					lock.Lock()
					defer lock.Unlock()
					var latest string
					err := db.QueryRowContext(hello.Context(), "SELECT generation FROM certificates WHERE id=?", selected.CertificateID).Scan(&latest)
					if err == nil && latest != generation {
						if replacement, err := readPanelKeyPair(root, selected, latest); err == nil {
							current, generation = replacement, latest
						}
					}
					return current, nil
				}}, nil
			}
		}
		log.Printf("面板选定证书无法加载，尝试使用服务配置: %v", err)
	}
	config, err := p.defaultTLS()
	p.active, p.https = panelTLSSelection{Host: p.fallbackHost}, config != nil
	return config, err
}

func (p *panel) settingsPage(w http.ResponseWriter, r *http.Request) {
	p.renderSettings(w, r, http.StatusOK, nil, "")
}

func (p *panel) renderSettings(w http.ResponseWriter, r *http.Request, status int, input *panelTLSSelection, problem string) {
	if p.runtime == nil {
		http.Error(w, "面板设置暂不可用", http.StatusServiceUnavailable)
		return
	}
	selection, err := readPanelTLS(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取面板设置", http.StatusInternalServerError)
		return
	}
	if selection.CertificateID == "" {
		selection.Host = p.runtime.fallbackHost
	}
	alert, err := readAlerts(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取告警配置", http.StatusInternalServerError)
		return
	}
	email, err := readSMTPSettings(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取邮箱推送设置", http.StatusInternalServerError)
		return
	}
	view := &panelSettingsView{Selection: selection, Active: p.runtime.active, Username: p.username,
		HTTPS: p.runtime.https, Pending: selection != p.runtime.active,
		Alert: panelAlertView{Kind: alert.Kind, Status: alert.Status, Checked: alert.Checked, Enabled: alert.URL != ""},
		SMTP: panelSMTPView{Host: email.Host, Port: email.Port, Mode: email.Mode, Username: email.Username,
			From: email.From, To: email.To, Status: email.Status, Checked: email.Checked}}
	if input != nil {
		view.Selection = *input
	}
	data := page{Settings: view, Problem: problem}
	switch r.URL.Query().Get("saved") {
	case "1":
		data.Message = "设置已保存。面板访问地址或证书的改动会在下次重启后生效。"
	case "dns":
		data.Message = "DNS 服务商设置已保存。"
	case "renewal":
		data.Message = "续期和时区设置已保存。"
	case "alerts":
		view.Alert.Notice = "告警设置已保存。"
	case "alert-test":
		view.Alert.Notice = "测试消息已送达。"
	case "smtp":
		view.SMTP.Notice = "邮箱推送设置已保存。"
	case "smtp-test":
		view.SMTP.Notice = "测试邮件已提交，请检查收件箱。"
	}
	p.render(w, r, status, data)
}

func (p *panel) savePanelTLS(w http.ResponseWriter, r *http.Request) {
	if p.runtime == nil || p.edge == nil {
		http.Error(w, "面板设置暂不可用", http.StatusServiceUnavailable)
		return
	}
	selection := panelTLSSelection{
		Host:          strings.ToLower(strings.TrimSpace(r.PostForm.Get("host"))),
		CertificateID: r.PostForm.Get("certificate_id"),
	}
	err := p.storePanelTLS(r.Context(), selection)
	if err != nil {
		p.renderSettings(w, r, http.StatusBadRequest, &selection, err.Error())
		return
	}
	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

func (p *panel) storePanelTLS(ctx context.Context, selection panelTLSSelection) error {
	p.mutate.Lock()
	defer p.mutate.Unlock()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if selection.CertificateID == "" {
		if _, err := p.runtime.defaultTLS(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM panel_tls WHERE id=1")
	} else {
		if !validPanelHost(selection.Host) || !certificateIDPattern.MatchString(selection.CertificateID) {
			return errors.New("请填写不含端口的面板 IP 或域名，并选择一张已签发的证书")
		}
		var generation string
		if err := tx.QueryRowContext(ctx, "SELECT generation FROM certificates WHERE id=?", selection.CertificateID).Scan(&generation); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errors.New("所选证书不存在")
			}
			return err
		}
		cert, err := readPanelKeyPair(p.edge.Root, selection, generation)
		if err != nil {
			return err
		}
		now := time.Now()
		if now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter) {
			return errors.New("所选证书已过期或尚未生效")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO panel_tls(id,host,certificate_id) VALUES (1,?,?)
			ON CONFLICT(id) DO UPDATE SET host=excluded.host,certificate_id=excluded.certificate_id`,
			selection.Host, selection.CertificateID)
		if err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (p *panel) panelCertificateHosts(ctx context.Context, db queryRower, id string) ([]string, error) {
	selection, err := readPanelTLS(ctx, db)
	if err != nil {
		return nil, err
	}
	var hosts []string
	if selection.CertificateID == id {
		hosts = append(hosts, selection.Host)
	}
	if p.runtime != nil && p.runtime.active.CertificateID == id && p.runtime.active != selection {
		hosts = append(hosts, p.runtime.active.Host)
	}
	return hosts, nil
}
