package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	hwregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/region"
)

type panelDNSView struct {
	Cloudflare, CloudflareStored, Huawei bool
	HuaweiRegion                         string
}

var huaweiRegion = regexp.MustCompile("^[a-z][a-z0-9-]{1,39}$")

func (p *panel) dnsSettings() panelDNSView {
	if p.acme == nil {
		return panelDNSView{}
	}
	_, cfErr := p.acme.readToken("")
	_, cfStoredErr := os.Stat(p.acme.dnsPath("cloudflare"))
	huawei, hwErr := p.acme.readHuaweiDNS()
	return panelDNSView{Cloudflare: cfErr == nil, CloudflareStored: cfStoredErr == nil, Huawei: hwErr == nil, HuaweiRegion: huawei.Region}
}

func (p *panel) saveDNSSettings(w http.ResponseWriter, r *http.Request) {
	if p.acme == nil {
		http.Error(w, "ACME 服务未就绪", http.StatusServiceUnavailable)
		return
	}
	p.mutate.Lock()
	err := p.acme.updateDNSSettings(r)
	p.mutate.Unlock()
	if err != nil {
		p.renderSettings(w, r, http.StatusBadRequest, nil, err.Error())
		return
	}
	http.Redirect(w, r, "/settings?saved=dns", http.StatusSeeOther)
}

func (a *acmeManager) updateDNSSettings(r *http.Request) error {
	form := r.PostForm.Get
	method := form("provider")
	if method != "cloudflare" && method != "huaweicloud" {
		return errors.New("请选择 DNS 服务商")
	}
	file := a.dnsPath(method)
	if form("action") == "clear" {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("无法清除 DNS 凭据")
		}
		return nil
	}
	var data []byte
	switch method {
	case "cloudflare":
		token := strings.TrimSpace(form("cf_token"))
		if !validDNSCredential(token) {
			return errors.New("请填写有效的 Cloudflare DNS API Token")
		}
		data = []byte(token)
	case "huaweicloud":
		config, err := a.readHuaweiDNS()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("无法读取已有华为云 DNS 配置")
		}
		config.Region = strings.TrimSpace(form("hw_region"))
		if value := strings.TrimSpace(form("hw_access_key")); value != "" {
			config.AccessKey = value
		}
		if value := strings.TrimSpace(form("hw_secret_key")); value != "" {
			config.SecretKey = value
		}
		if !validDNSCredential(config.AccessKey) || !validDNSCredential(config.SecretKey) || !huaweiRegion.MatchString(config.Region) {
			return errors.New("请填写有效的华为云 AK、SK 和区域")
		}
		if _, err := hwregion.SafeValueOf(config.Region); err != nil {
			return errors.New("无法加载该华为云 DNS 区域配置")
		}
		data, err = json.Marshal(config)
		if err != nil {
			return err
		}
	}
	if err := writePrivateFile(file, data); err != nil {
		return errors.New("无法保存 DNS 凭据")
	}
	return nil
}

func (p *panel) saveACMESchedule(w http.ResponseWriter, r *http.Request) {
	if p.acme == nil {
		http.Error(w, "ACME 服务未就绪", http.StatusServiceUnavailable)
		return
	}
	form := r.PostForm.Get
	days, err := strconv.Atoi(form("lead_days"))
	if err != nil || days < 0 || days > 30 {
		p.renderSettings(w, r, http.StatusBadRequest, nil, "续期提前天数须在 0 到 30 之间。0 为自动。")
		return
	}
	s := renewalSettings{TimeZone: strings.TrimSpace(form("timezone")), Clock: strings.TrimSpace(form("renew_clock")), LeadDays: days}
	if _, err := s.location(); err != nil || len(s.TimeZone) > 100 || s.TimeZone == "Local" {
		p.renderSettings(w, r, http.StatusBadRequest, nil, "请输入有效时区，例如 Asia/Shanghai、America/New_York 或 UTC。")
		return
	}
	if s.Clock != "" {
		clock, err := time.Parse("15:04", s.Clock)
		if err != nil || clock.Format("15:04") != s.Clock {
			p.renderSettings(w, r, http.StatusBadRequest, nil, "请用 HH:mm 格式填写执行时刻。")
			return
		}
	}
	p.mutate.Lock()
	err = p.acme.saveRenewalSettings(r.Context(), s)
	p.mutate.Unlock()
	if err != nil {
		p.renderSettings(w, r, http.StatusBadRequest, nil, "无法保存续期设置。"+err.Error())
		return
	}
	p.acme.notify()
	http.Redirect(w, r, "/settings?saved=renewal", http.StatusSeeOther)
}
