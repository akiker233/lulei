package main

import (
	"net/http"
	"strings"
	"time"
)

func (p *panel) alertsPage(w http.ResponseWriter, r *http.Request) {
	p.renderAlerts(w, r, http.StatusOK, "")
}

func (p *panel) renderAlerts(w http.ResponseWriter, r *http.Request, code int, problem string) {
	s, err := readAlerts(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取告警配置", http.StatusInternalServerError)
		return
	}
	view := &operationsView{Section: "alerts", Problem: problem, AlertEnabled: s.URL != "",
		Alert: alertSettings{Kind: s.Kind, Status: s.Status}}
	if s.Checked != 0 {
		view.AlertTime = time.Unix(s.Checked, 0).Local().Format("2006-01-02 15:04:05 MST")
	}
	switch r.URL.Query().Get("result") {
	case "saved":
		view.Notice = "告警设置已保存。"
	case "tested":
		view.Notice = "测试消息已送达。"
	}
	p.render(w, r, code, page{Ops: view})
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
			p.renderAlerts(w, r, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := storeAlertSettings(r.Context(), p.db, kind, endpoint); err != nil {
		http.Error(w, "无法保存告警配置", http.StatusInternalServerError)
		return
	}
	if p.ops != nil && p.ops.alerts != nil {
		select {
		case p.ops.alerts.wake <- struct{}{}:
		default:
		}
	}
	http.Redirect(w, r, "/alerts?result=saved", http.StatusSeeOther)
}

func (p *panel) testAlert(w http.ResponseWriter, r *http.Request) {
	s, err := readAlerts(r.Context(), p.db)
	if err != nil || s.URL == "" || p.ops == nil || p.ops.alerts == nil {
		p.renderAlerts(w, r, http.StatusBadRequest, "请先保存 Webhook 地址。")
		return
	}
	a := p.ops.alerts
	m := alertMessage{Event: "test", Title: "告警测试", Message: "路垒已成功连接当前 Webhook。"}
	if err = a.send(r.Context(), s, m); err != nil {
		_ = a.recordStatus(r.Context(), s, err.Error())
		p.renderAlerts(w, r, http.StatusBadGateway, err.Error())
		return
	}
	if err := a.recordStatus(r.Context(), s, "测试消息已送达"); err != nil {
		http.Error(w, "测试消息已送达，无法保存状态", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/alerts?result=tested", http.StatusSeeOther)
}
