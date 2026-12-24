package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookBudgetDelivery(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	db, err := openDB(filepath.Join(root, "sites.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var attempts atomic.Int32
	var validMessage atomic.Bool
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Kind string `json:"msgtype"`
			Text struct{ Content string }
		}
		if r.Method == "POST" && r.Header.Get("X-Lulei-Event") == "traffic_budget" &&
			json.NewDecoder(r.Body).Decode(&payload) == nil && payload.Kind == "text" &&
			strings.Contains(payload.Text.Content, "85%") {
			validMessage.Store(true)
		}
		if attempts.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"errcode":45009}`))
			return
		}
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer receiver.Close()
	const wecomURL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fixture"
	if err := validateWebhook(wecomWebhook, wecomURL); err != nil {
		t.Fatal(err)
	}
	if err := validateWebhook(wecomWebhook, receiver.URL); err == nil {
		t.Fatal("a non-WeCom destination was accepted as a WeCom URL")
	}
	// Use a local HTTPS receiver only inside the test to check the provider's response contract.
	if err := storeAlertSettings(ctx, db, wecomWebhook, receiver.URL); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.January, 15, 12, 0, 0, 0, time.Local)
	cycle := budgetCycle(now, 1)
	if _, err := db.Exec(`INSERT INTO traffic_budgets(site_id,quota,bill_day,mode,path,rate,prior,prior_cycle)
		VALUES(0,?,1,'alert','',0,?,?)`, 500*gb, 425*gb, cycle); err != nil {
		t.Fatal(err)
	}
	notifier := alerts{db: db, root: root, client: receiver.Client()}
	var retry alertRetries
	if err := notifier.dispatch(ctx, now, &retry); err == nil || !strings.Contains(err.Error(), "45009") {
		t.Fatalf("expected provider-level failure: %v", err)
	}
	now = now.Add(5 * time.Minute)
	if err := notifier.dispatch(ctx, now, &retry); err != nil {
		t.Fatal(err)
	}
	if err := notifier.dispatch(ctx, now, &retry); err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || !validMessage.Load() {
		t.Fatalf("expected one retry followed by deduplication, got %d attempts", attempts.Load())
	}
	settings, err := readAlerts(ctx, db)
	if err != nil || settings.Status != "告警已送达" {
		t.Fatalf("delivery result not persisted: %q %v", settings.Status, err)
	}
	if err := storeAlertSettings(ctx, db, wecomWebhook, ""); err != nil {
		t.Fatal(err)
	}
	if err := notifier.dispatch(ctx, now, &retry); err != nil || attempts.Load() != 2 {
		t.Fatalf("disabled webhook sent requests: %v", err)
	}
}

func TestAlertSettingsInPanelSettings(t *testing.T) {
	db, err := openDB(filepath.Join(t.TempDir(), "sites.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Lulei-Event") != "test" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("{\"errcode\":0}"))
	}))
	defer receiver.Close()
	ops := &operations{alerts: &alerts{db: db, client: receiver.Client()}}
	panel := newPanel(db, nil, "fixture-password", &panelRuntime{username: "tester"}, ops, nil)
	var session *http.Cookie
	request := func(path string, form url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		method := http.MethodGet
		if form != nil {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, "http://localhost"+path, strings.NewReader(form.Encode()))
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if session != nil {
			r.AddCookie(session)
		}
		rec := httptest.NewRecorder()
		panel.ServeHTTP(rec, r)
		if rec.Code != status {
			t.Fatalf("%s %s returned %d, want %d", method, path, rec.Code, status)
		}
		return rec
	}
	if got := request("/alerts", nil, http.StatusSeeOther).Header().Get("Location"); got != "/login?next=alerts" {
		t.Fatalf("logged-out bookmark went to %q", got)
	}
	login := request("/login", url.Values{"username": {"tester"}, "password": {"fixture-password"}, "next": {"alerts"}}, http.StatusSeeOther)
	if login.Header().Get("Location") != alertSettingsPath || len(login.Result().Cookies()) != 1 {
		t.Fatal("login did not return to the alert settings")
	}
	session = login.Result().Cookies()[0]
	if request("/alerts", nil, http.StatusSeeOther).Header().Get("Location") != alertSettingsPath {
		t.Fatal("old alert URL did not redirect to settings")
	}
	page := request("/settings", nil, http.StatusOK).Body.String()
	csrf := regexp.MustCompile("name=\"csrf\" value=\"([^\"]+)\"").FindStringSubmatch(page)
	if len(csrf) != 2 || !strings.Contains(page, "id=\"alert-settings\"") {
		t.Fatal("settings page did not include the alert form")
	}
	form := url.Values{"csrf": {csrf[1]}, "kind": {"wecom"}}
	request("/alerts/save", form, http.StatusBadRequest)
	const endpoint = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=private-test-token"
	form.Set("url", endpoint)
	saved := request("/alerts/save", form, http.StatusSeeOther)
	if got := saved.Header().Get("Location"); got != "/settings?saved=alerts#alert-settings" {
		t.Fatalf("save redirected to %q", got)
	}
	page = request("/settings?saved=alerts", nil, http.StatusOK).Body.String()
	if !strings.Contains(page, "告警设置已保存。") || !strings.Contains(page, "已保存，留空沿用") ||
		strings.Contains(page, "private-test-token") {
		t.Fatal("saved Webhook status or credential masking was incorrect")
	}
	// Use a local HTTPS receiver to exercise the test button without contacting WeCom.
	if err := storeAlertSettings(t.Context(), db, wecomWebhook, receiver.URL); err != nil {
		t.Fatal(err)
	}
	tested := request("/alerts/test", form, http.StatusSeeOther)
	if got := tested.Header().Get("Location"); got != "/settings?saved=alert-test#alert-settings" {
		t.Fatalf("test message redirected to %q", got)
	}
	page = request("/settings?saved=alert-test", nil, http.StatusOK).Body.String()
	if !strings.Contains(page, "测试消息已送达。") || !strings.Contains(page, "最近发送") {
		t.Fatal("test result was not shown on the settings page")
	}
	form.Set("action", "disable")
	request("/alerts/save", form, http.StatusSeeOther)
	page = request("/settings", nil, http.StatusOK).Body.String()
	if strings.Contains(page, "发送测试消息") {
		t.Fatal("disabled webhook still offered to send test messages")
	}
	sender, messages := newSMTPFixture(t, receiver.TLS.Certificates[0], "tls", false)
	ops.alerts.smtp = sender
	mailForm := url.Values{"csrf": {csrf[1]}, "smtp_host": {"example.com"}, "smtp_port": {"465"}, "smtp_mode": {"tls"},
		"smtp_username": {"fixture-user"}, "smtp_password": {smtpTestPassword},
		"smtp_from": {"sender@example.com"}, "smtp_to": {"receiver@example.com"}}
	if got := request("/alerts/smtp/save", mailForm, http.StatusSeeOther).Header().Get("Location"); got != "/settings?saved=smtp#smtp-settings" {
		t.Fatalf("mail setup redirected to %q", got)
	}
	page = request("/settings?saved=smtp", nil, http.StatusOK).Body.String()
	if !strings.Contains(page, "邮箱推送设置已保存。") || !strings.Contains(page, "发送测试邮件") ||
		strings.Contains(page, smtpTestPassword) {
		t.Fatal("email settings page did not show configuration safely")
	}
	mailForm.Set("smtp_password", "")
	mailForm.Set("smtp_host", "different.example.com")
	request("/alerts/smtp/save", mailForm, http.StatusBadRequest)
	mailForm.Set("smtp_host", "example.com")
	request("/alerts/smtp/save", mailForm, http.StatusSeeOther)
	if got := request("/alerts/smtp/test", mailForm, http.StatusSeeOther).Header().Get("Location"); got != "/settings?saved=smtp-test#smtp-settings" {
		t.Fatalf("test email redirected to %q", got)
	}
	if len(messages) != 1 {
		t.Fatal("the SMTP test action did not send an email")
	}
	mailForm.Set("action", "disable")
	request("/alerts/smtp/save", mailForm, http.StatusSeeOther)
	settings, err := readSMTPSettings(t.Context(), db)
	if err != nil || settings.Password != "" || settings.Host != "" {
		t.Fatal("disabling email did not clear the saved credential")
	}
}
