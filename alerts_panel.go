package main

import (
	"net/http"
	"strings"
)

const alertSettingsPath = "/settings#alert-settings"

type panelAlertView struct {
	Kind, Status, Notice string
	Checked              int64
	Enabled              bool
}

func (p *panel) saveAlerts(w http.ResponseWriter, r *http.Request) {
	s, err := readAlerts(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取告警配置", http.StatusInternalServerError)
		return
	}
	kind, endpoint := r.PostForm.Get("kind"), strings.TrimSpace(r.PostForm.Get("url"))
	if r.PostForm.Get("action") == "disable" {
		kind, endpoint = s.Kind, ""
	} else {
		if endpoint == "" && kind == s.Kind {
			endpoint = s.URL
		}
		if err := validateWebhook(kind, endpoint); err != nil {
			p.renderSettings(w, r, http.StatusBadRequest, nil, err.Error())
			return
		}
	}
	if err := storeAlertSettings(r.Context(), p.db, kind, endpoint); err != nil {
		http.Error(w, "无法保存告警配置", http.StatusInternalServerError)
		return
	}
	p.notifyAlerts()
	http.Redirect(w, r, "/settings?saved=alerts#alert-settings", http.StatusSeeOther)
}

func (p *panel) notifyAlerts() {
	if p.ops != nil && p.ops.alerts != nil {
		select {
		case p.ops.alerts.wake <- struct{}{}:
		default:
		}
	}
}

func (p *panel) testAlert(w http.ResponseWriter, r *http.Request) {
	s, err := readAlerts(r.Context(), p.db)
	if err != nil || s.URL == "" || p.ops == nil || p.ops.alerts == nil {
		p.renderSettings(w, r, http.StatusBadRequest, nil, "请先保存 Webhook 地址。")
		return
	}
	a := p.ops.alerts
	m := alertMessage{Event: "test", Title: "告警测试", Message: "路垒已成功连接当前 Webhook。"}
	if err = a.send(r.Context(), s, m); err != nil {
		_ = a.recordStatus(r.Context(), s, err.Error())
		p.renderSettings(w, r, http.StatusBadGateway, nil, err.Error())
		return
	}
	if err := a.recordStatus(r.Context(), s, "测试消息已送达"); err != nil {
		http.Error(w, "测试消息已送达，无法保存状态", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings?saved=alert-test#alert-settings", http.StatusSeeOther)
}
