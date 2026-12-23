package main

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRenewalDateWithTimeZone(t *testing.T) {
	expires := time.Date(2027, 1, 20, 2, 0, 0, 0, time.UTC)
	leaf := &x509.Certificate{NotBefore: expires.AddDate(0, 0, -90), NotAfter: expires}
	now := expires.AddDate(0, 0, -40)
	legacy := renewalDate(leaf, now, renewalSettings{})
	if want := expires.Add(-30 * 24 * time.Hour); !legacy.Equal(want) {
		t.Fatalf("default schedule = %v, want %v", legacy, want)
	}
	settings := renewalSettings{TimeZone: "Asia/Shanghai", Clock: "01:30", LeadDays: 7}
	want := time.Date(2027, 1, 12, 17, 30, 0, 0, time.UTC)
	if got := renewalDate(leaf, now, settings); !got.Equal(want) {
		t.Fatalf("configured schedule = %v, want %v", got, want)
	}
	location, err := settings.location()
	if err != nil {
		t.Fatal(err)
	}
	if got := formatPanelUnix(want.Unix(), location, "2006-01-02 15:04 UTC-07:00"); got != "2027-01-13 01:30 UTC+08:00" {
		t.Fatalf("incorrect display time: %s", got)
	}
	now = expires.Add(-time.Hour)
	if got := renewalDate(leaf, now, settings); !got.Equal(now.Add(time.Minute)) {
		t.Fatalf("late renewal should be attempted promptly, got %v", got)
	}

	expires = time.Date(2027, 3, 21, 16, 0, 0, 0, time.UTC)
	leaf = &x509.Certificate{NotBefore: expires.AddDate(0, 0, -90), NotAfter: expires}
	settings = renewalSettings{TimeZone: "America/New_York", Clock: "02:30", LeadDays: 7}
	want = time.Date(2027, 3, 13, 7, 30, 0, 0, time.UTC)
	if got := renewalDate(leaf, expires.AddDate(0, 0, -40), settings); !got.Equal(want) {
		t.Fatalf("schedule across the daylight saving change = %v, want %v", got, want)
	}
}

func TestManagedDNSCredentials(t *testing.T) {
	a := &acmeManager{root: t.TempDir()}
	store := func(form url.Values) error {
		r := httptest.NewRequest(http.MethodPost, "/settings/dns", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return a.updateDNSSettings(r)
	}
	const oldID = "01234567890123456789012345678901"
	if err := writePrivateFile(a.orderTokenPath(oldID), []byte("legacy-token")); err != nil {
		t.Fatal(err)
	}
	if token, err := a.readToken(oldID); err != nil || token != "legacy-token" {
		t.Fatalf("existing order lost its credentials: %v", err)
	}
	if err := store(url.Values{"provider": {"cloudflare"}, "cf_token": {"common-token"}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", oldID} {
		if token, err := a.readToken(id); err != nil || token != "common-token" {
			t.Fatalf("global Cloudflare token not used: %v", err)
		}
	}
	if err := store(url.Values{"provider": {"cloudflare"}, "action": {"clear"}}); err != nil {
		t.Fatal(err)
	}
	if token, err := a.readToken(oldID); err != nil || token != "legacy-token" {
		t.Fatalf("clearing global token removed the fallback: %v", err)
	}
	huawei := url.Values{"provider": {"huaweicloud"}, "hw_region": {"cn-north-4"},
		"hw_access_key": {"fixture-access"}, "hw_secret_key": {"fixture-secret"}}
	if err := store(huawei); err != nil {
		t.Fatal(err)
	}
	if err := store(url.Values{"provider": {"huaweicloud"}, "hw_region": {"cn-south-1"}}); err != nil {
		t.Fatal("updating only the region should retain stored credentials:", err)
	}
	value, err := a.readHuaweiDNS()
	if err != nil || value.AccessKey != "fixture-access" || value.SecretKey != "fixture-secret" || value.Region != "cn-south-1" {
		t.Fatal("Huawei region update did not retain the previous credentials")
	}
	if err := hideTokens(errors.New("fixture-access fixture-secret"), value.AccessKey, value.SecretKey); err.Error() != "[已隐藏] [已隐藏]" {
		t.Fatal("Huawei credentials were not redacted")
	}
}
