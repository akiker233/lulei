package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/*.html web/static/*
var webFiles embed.FS

var buildVersion = "开发版"

var pageTemplate = template.Must(template.New("panel").Funcs(template.FuncMap{
	"panelTime": formatPanelTime,
	"panelUnix": formatPanelUnix,
	"version":   func() string { return buildVersion },
}).ParseFS(webFiles, "web/*.html"))

type panel struct {
	db       *sql.DB
	edge     *edge
	csrf     string
	secret   [sha256.Size]byte
	username string
	runtime  *panelRuntime
	mutate   sync.Mutex
	authMu   sync.Mutex
	sessions map[[sha256.Size]byte]time.Time
	failures map[string]loginFailures
	ops      *operations
	acme     *acmeManager
}

type page struct {
	Ops                          *operationsView
	Settings                     *panelSettingsView
	Location                     *time.Location
	ACMEOrders                   []acmeOrder
	ACMEForm                     acmeOrder
	ShowACME                     bool
	Sites                        []Site
	Certificates                 []certificate
	CertEdit                     *certificateEdit
	Form                         Site
	CSRF, Message, Problem       string
	CertificateName              string
	Live                         int
	CertPage, ShowSite, ShowCert bool
}

func newPanel(db *sql.DB, edge *edge, password string, config *panelRuntime, ops *operations, acme *acmeManager) http.Handler {
	p := &panel{
		db: db, edge: edge, csrf: rand.Text(), secret: sha256.Sum256([]byte(password)),
		sessions: make(map[[sha256.Size]byte]time.Time), failures: make(map[string]loginFailures),
		ops: ops, acme: acme, username: config.username, runtime: config,
	}
	if acme != nil {
		acme.publish = p.change
	}
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFiles, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", p.loginPage)
	mux.HandleFunc("POST /login", p.login)
	mux.HandleFunc("POST /logout", p.logout)
	mux.HandleFunc("GET /{$}", p.index)
	mux.HandleFunc("POST /sites/save", p.save)
	mux.HandleFunc("POST /sites/delete", p.remove)
	mux.HandleFunc("GET /certificates", p.certificates)
	mux.HandleFunc("POST /certificates/add", p.addCertificate)
	mux.HandleFunc("POST /certificates/update", p.updateCertificate)
	mux.HandleFunc("POST /certificates/export", p.exportCertificate)
	mux.HandleFunc("POST /certificates/delete", p.deleteCertificate)
	mux.HandleFunc("POST /certificates/acme", p.addACME)
	mux.HandleFunc("POST /certificates/acme/retry", p.retryACME)
	mux.HandleFunc("POST /certificates/acme/confirm-dns", p.confirmACMEDNS)
	mux.HandleFunc("GET /security", p.securityPage)
	mux.HandleFunc("POST /security/release", p.releaseBan)
	mux.HandleFunc("GET /protection", p.protectionPage)
	mux.HandleFunc("POST /protection/save", p.savePathRule)
	mux.HandleFunc("POST /protection/delete", p.removePathRule)
	mux.HandleFunc("GET /traffic", p.trafficPage)
	mux.HandleFunc("POST /traffic/save", p.saveTrafficBudget)
	mux.HandleFunc("GET /traffic/limits", p.trafficLimitsPage)
	mux.HandleFunc("POST /traffic/limits/save", p.saveTrafficLimit)
	mux.HandleFunc("POST /traffic/limits/delete", p.deleteTrafficLimit)
	mux.Handle("GET /alerts", http.RedirectHandler(alertSettingsPath, http.StatusSeeOther))
	mux.HandleFunc("POST /alerts/save", p.saveAlerts)
	mux.HandleFunc("POST /alerts/test", p.testAlert)
	mux.HandleFunc("POST /alerts/smtp/save", p.saveSMTP)
	mux.HandleFunc("POST /alerts/smtp/test", p.testSMTP)
	mux.HandleFunc("GET /settings", p.settingsPage)
	mux.HandleFunc("POST /settings/tls", p.savePanelTLS)
	mux.HandleFunc("POST /settings/dns", p.saveDNSSettings)
	mux.HandleFunc("POST /settings/schedule", p.saveACMESchedule)
	origin := http.NewCrossOriginProtection()
	publicHost := config.active.Host
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		host = strings.ToLower(host)
		isLocal := host == "127.0.0.1" || host == "localhost"
		if !isLocal && (publicHost == "" || host != publicHost) {
			http.Error(w, "管理面板不接受该访问地址", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		if err := origin.Check(r); err != nil {
			http.Error(w, "请从管理面板提交表单", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/login" || strings.HasPrefix(r.URL.Path, "/static/") {
			mux.ServeHTTP(w, r)
			return
		}
		if !p.loggedIn(r) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				destination := "/login"
				if r.URL.Path == "/certificates" {
					destination += "?next=certificates"
				} else if r.URL.Path == "/settings" {
					destination += "?next=settings"
				} else if r.URL.Path == "/alerts" {
					destination += "?next=alerts"
				}
				http.Redirect(w, r, destination, http.StatusSeeOther)
			} else {
				http.Error(w, "请先登录管理面板", http.StatusUnauthorized)
			}
			return
		}
		if r.Method == http.MethodPost {
			limit := int64(16 << 10)
			if r.URL.Path == "/certificates/add" || r.URL.Path == "/certificates/update" {
				limit = 256 << 10
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			if err := r.ParseForm(); err != nil || subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(p.csrf)) != 1 {
				http.Error(w, "表单验证失败，请刷新页面后重试", http.StatusForbidden)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func (p *panel) serve(w http.ResponseWriter, r *http.Request, status int, form Site, problem string) {
	sites, err := listSites(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取站点", http.StatusInternalServerError)
		log.Print(err)
		return
	}
	message := ""
	switch r.URL.Query().Get("result") {
	case "saved":
		message = "站点已保存，配置已生效。"
	case "deleted":
		message = "站点已删除。"
	}
	live := 0
	for _, s := range sites {
		if s.Enabled {
			live++
		}
	}
	p.render(w, r, status, page{
		Sites: sites, Form: form, Message: message, Problem: problem, Live: live,
		ShowSite: form.ID != 0 || problem != "" || r.URL.Query().Get("new") == "1",
	})
}

func (p *panel) render(w http.ResponseWriter, r *http.Request, status int, data page) {
	data.CSRF = p.csrf
	settings, err := readRenewalSettings(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取续期与时区设置", http.StatusInternalServerError)
		return
	}
	data.Location, err = settings.location()
	if err != nil {
		http.Error(w, "无法加载面板时区", http.StatusInternalServerError)
		return
	}
	if data.Settings != nil {
		data.Settings.Schedule = settings
		data.Settings.DNS = p.dnsSettings()
	}
	if data.CertPage || data.ShowSite || data.Settings != nil {
		var err error
		data.Certificates, err = listCertificates(r.Context(), p.db)
		if err != nil {
			log.Print(err)
			http.Error(w, "无法读取证书", http.StatusInternalServerError)
			return
		}
	}
	if data.CertPage {
		var err error
		if p.edge != nil {
			for i := range data.Certificates {
				data.Certificates[i].Brand = certificateBrand(p.edge.Root, data.Certificates[i])
			}
		}
		data.ACMEOrders, err = listACMEOrders(r.Context(), p.db)
		if err != nil {
			log.Print(err)
			http.Error(w, "无法读取自动证书任务", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pageTemplate.ExecuteTemplate(w, "index.html", data); err != nil {
		log.Print(err)
	}
}

func (p *panel) certificates(w http.ResponseWriter, r *http.Request) {
	if id := r.URL.Query().Get("edit"); id != "" {
		p.certificateEditor(w, r, id, "", "", http.StatusOK)
		return
	}
	data := page{
		CertPage: true, ShowCert: r.URL.Query().Get("new") == "1",
		ShowACME: r.URL.Query().Get("new") == "acme", ACMEForm: acmeOrder{Method: "cloudflare"},
	}
	switch r.URL.Query().Get("result") {
	case "added":
		data.Message = "证书已导入，可以在站点的 HTTPS 设置中选择。"
	case "updated":
		data.Message = "证书已更新。"
	case "removed":
		data.Message = "证书及相关续期任务已删除。"
	case "remove-cleanup":
		data.Message = "证书记录已删除，部分本地文件清理失败。"
	case "queued":
		data.Message = "证书申请已排队，完成后可以在站点中选择。"
	case "retried":
		data.Message = "任务已重新排队。"
	case "dns-queued":
		data.Message = "DNS 验证已提交，刷新页面可查看结果。"
	}
	p.render(w, r, http.StatusOK, data)
}

func (p *panel) addCertificate(w http.ResponseWriter, r *http.Request) {
	if p.edge == nil {
		http.Error(w, "OpenResty 未就绪", http.StatusServiceUnavailable)
		return
	}
	name := r.PostForm.Get("name")
	err := importCertificate(p.db, p.edge.Root, name, r.PostForm.Get("chain"), r.PostForm.Get("key"))
	if err != nil {
		p.render(w, r, http.StatusBadRequest, page{CertPage: true, ShowCert: true, CertificateName: name, Problem: err.Error()})
		return
	}
	http.Redirect(w, r, "/certificates?result=added", http.StatusSeeOther)
}

func (p *panel) index(w http.ResponseWriter, r *http.Request) {
	form := Site{Enabled: true, MaxRequests: 180, Window: 10, Ban: 120, Connections: 20}
	if id := r.URL.Query().Get("edit"); id != "" {
		sites, err := listSites(r.Context(), p.db)
		if err != nil {
			http.Error(w, "无法读取站点", http.StatusInternalServerError)
			return
		}
		for _, s := range sites {
			if strconv.FormatInt(s.ID, 10) == id {
				p.serve(w, r, http.StatusOK, s, "")
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	p.serve(w, r, http.StatusOK, form, "")
}

func (p *panel) save(w http.ResponseWriter, r *http.Request) {
	val := r.PostForm.Get
	form := Site{
		Name: val("name"), Domain: val("domain"), Aliases: val("aliases"), Origin: val("origin"), StaticRoot: val("static_root"),
		Enabled: val("enabled") == "on", TLS: val("tls") == "on",
		PreserveHost: val("preserve_host") == "on", CachePrefix: val("cache_prefix"),
		CertificateID: val("certificate_id"),
	}
	if r.PostForm.Has("domains") {
		form.Domain, form.Aliases, _ = strings.Cut(val("domains"), "\n")
	}
	var err error
	form.ID, err = strconv.ParseInt(val("id"), 10, 64)
	if err != nil || form.ID < 0 {
		http.Error(w, "站点编号无效", http.StatusBadRequest)
		return
	}
	fields := []struct {
		name string
		dest *int
	}{{"max_requests", &form.MaxRequests}, {"window", &form.Window}, {"ban", &form.Ban},
		{"connections", &form.Connections}, {"download_kib", &form.DownloadKiB}}
	for _, field := range fields {
		*field.dest, err = strconv.Atoi(val(field.name))
		if err != nil {
			p.serve(w, r, http.StatusBadRequest, form, "限流和封禁参数需要填写整数。")
			return
		}
	}
	if err := form.validate(); err != nil {
		p.serve(w, r, http.StatusBadRequest, form, err.Error())
		return
	}
	err = p.change(func(ctx context.Context, tx *sql.Tx) error {
		if err := checkSiteCertificate(ctx, tx, p.edge.Root, form); err != nil {
			return err
		}
		return putSite(ctx, tx, form)
	})
	if err != nil {
		message := err.Error()
		if strings.Contains(message, "UNIQUE constraint failed: sites.domain") {
			message = "这个域名已经存在，请编辑现有站点。"
		}
		p.serve(w, r, http.StatusBadRequest, form, message)
		return
	}
	http.Redirect(w, r, "/?result=saved", http.StatusSeeOther)
}

func (p *panel) remove(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if err != nil || id < 1 || r.PostForm.Get("confirm") != "on" {
		http.Error(w, "请确认要删除的站点", http.StatusBadRequest)
		return
	}
	err = p.change(func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM path_rules WHERE site_id=?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM traffic_budgets WHERE site_id=?", id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM traffic_limits WHERE site_id=?", id); err != nil {
			return err
		}
		return requireSite(tx.ExecContext(ctx, "DELETE FROM sites WHERE id=?", id))
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/?result=deleted", http.StatusSeeOther)
}

func (p *panel) change(write func(context.Context, *sql.Tx) error) error {
	if p.edge == nil {
		return errors.New("OpenResty 未就绪")
	}
	p.mutate.Lock()
	defer p.mutate.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := write(ctx, tx); err != nil {
		return err
	}
	sites, err := listSites(ctx, tx)
	if err != nil {
		return err
	}
	return p.edge.publish(sites, tx.Commit)
}
