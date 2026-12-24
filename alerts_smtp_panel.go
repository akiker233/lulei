package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

type panelSMTPView struct {
	Host, Mode, Username, From, To, Status, Notice string
	Port                                           int
	Checked                                        int64
}

func (p *panel) storeSMTPForm(r *http.Request) error {
	ctx := r.Context()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("无法保存邮箱推送设置")
	}
	defer tx.Rollback()
	current, err := readSMTPSettings(ctx, tx)
	if err != nil {
		return errors.New("无法读取邮箱推送设置")
	}
	form := r.PostForm.Get
	s := defaultSMTPSettings()
	if form("action") != "disable" {
		s.Host = strings.ToLower(strings.TrimSpace(form("smtp_host")))
		s.Port, _ = strconv.Atoi(form("smtp_port"))
		s.Mode = form("smtp_mode")
		s.Username = strings.TrimSpace(form("smtp_username"))
		s.Password = form("smtp_password")
		s.From = strings.TrimSpace(form("smtp_from"))
		s.To = strings.TrimSpace(form("smtp_to"))
		if s.Password == "" && s.Host == current.Host && s.Port == current.Port &&
			s.Mode == current.Mode && s.Username == current.Username {
			s.Password = current.Password
		}
		if err := validateSMTPSettings(s); err != nil {
			return err
		}
	}
	if err := storeSMTPSettings(ctx, tx, current, s); err != nil {
		return errors.New("无法保存邮箱推送设置")
	}
	if err := tx.Commit(); err != nil {
		return errors.New("无法保存邮箱推送设置")
	}
	return nil
}

func (p *panel) saveSMTP(w http.ResponseWriter, r *http.Request) {
	if err := p.storeSMTPForm(r); err != nil {
		p.renderSettings(w, r, http.StatusBadRequest, nil, err.Error())
		return
	}
	p.notifyAlerts()
	http.Redirect(w, r, "/settings?saved=smtp#smtp-settings", http.StatusSeeOther)
}

func (p *panel) testSMTP(w http.ResponseWriter, r *http.Request) {
	s, err := readSMTPSettings(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取邮箱推送设置", http.StatusInternalServerError)
		return
	}
	if s.Host == "" || p.ops == nil || p.ops.alerts == nil {
		p.renderSettings(w, r, http.StatusBadRequest, nil, "请先保存邮箱推送设置。")
		return
	}
	a := p.ops.alerts
	m := alertMessage{Event: "test", Title: "告警测试", Message: "这是路垒发送的邮箱推送测试。"}
	if err := a.smtp.send(r.Context(), s, m); err != nil {
		_ = a.recordSMTPStatus(r.Context(), s, err.Error())
		p.renderSettings(w, r, http.StatusBadGateway, nil, err.Error())
		return
	}
	if err := a.recordSMTPStatus(r.Context(), s, "测试邮件已提交到 SMTP 服务器"); err != nil {
		http.Error(w, "测试邮件已提交，无法保存状态", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/settings?saved=smtp-test#smtp-settings", http.StatusSeeOther)
}
