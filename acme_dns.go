package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/huaweicloud"
)

type huaweiDNSSettings struct {
	AccessKey string
	SecretKey string
	Region    string
}

func (a *acmeManager) dnsPath(method string) string {
	return filepath.Join(a.root, "acme-private", "dns", method)
}

func (a *acmeManager) orderTokenPath(id string) string {
	return filepath.Join(a.root, "acme-private", "tokens", id)
}

func validDNSCredential(value string) bool {
	return value != "" && len(value) <= 512 && strings.IndexFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) == -1
}

func (a *acmeManager) readToken(id string) (string, error) {
	paths := []string{a.dnsPath("cloudflare")}
	if id != "" {
		paths = append(paths, a.orderTokenPath(id))
	}
	if a.tokenFile != "" {
		paths = append(paths, a.tokenFile)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !validDNSCredential(strings.TrimSpace(string(data))) {
			return "", errors.New("Cloudflare DNS API Token 无法读取")
		}
		return strings.TrimSpace(string(data)), nil
	}
	return "", errors.New("请先在设置中配置 Cloudflare DNS API Token")
}

func (a *acmeManager) readHuaweiDNS() (huaweiDNSSettings, error) {
	var value huaweiDNSSettings
	data, err := os.ReadFile(a.dnsPath("huaweicloud"))
	if err != nil {
		return value, err
	}
	err = json.Unmarshal(data, &value)
	return value, err
}

func (a *acmeManager) dnsProvider(method, orderID string) (challenge.Provider, []string, error) {
	switch method {
	case "cloudflare":
		token, err := a.readToken(orderID)
		if err != nil {
			return nil, nil, err
		}
		config := cloudflare.NewDefaultConfig()
		config.AuthToken, config.BaseURL = token, a.dnsAPI
		provider, err := cloudflare.NewDNSProviderConfig(config)
		return provider, []string{token}, err
	case "huaweicloud":
		value, err := a.readHuaweiDNS()
		if err != nil {
			return nil, nil, errors.New("请先在设置中配置华为云 DNS 的 AK、SK 和区域")
		}
		config := huaweicloud.NewDefaultConfig()
		config.AccessKeyID, config.SecretAccessKey, config.Region = value.AccessKey, value.SecretKey, value.Region
		provider, err := huaweicloud.NewDNSProviderConfig(config)
		return provider, []string{value.AccessKey, value.SecretKey}, err
	default:
		return nil, nil, fmt.Errorf("不支持的 DNS 验证方式 %q", method)
	}
}

func hideTokens(err error, tokens ...string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	for _, token := range tokens {
		if token != "" {
			message = strings.ReplaceAll(message, token, "[已隐藏]")
		}
	}
	return errors.New(message)
}
