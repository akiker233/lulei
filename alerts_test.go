package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	now := time.Now()
	cycle := budgetCycle(now, 1)
	if _, err := db.Exec(`INSERT INTO traffic_budgets(site_id,quota,bill_day,mode,path,rate,prior,prior_cycle)
		VALUES(0,?,1,'alert','',0,?,?)`, 500*gb, 425*gb, cycle); err != nil {
		t.Fatal(err)
	}
	notifier := alerts{db: db, root: root, client: receiver.Client()}
	if err := notifier.dispatch(ctx, now); err == nil || !strings.Contains(err.Error(), "45009") {
		t.Fatalf("expected provider-level failure: %v", err)
	}
	if err := notifier.dispatch(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := notifier.dispatch(ctx, now); err != nil {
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
	if err := notifier.dispatch(ctx, now); err != nil || attempts.Load() != 2 {
		t.Fatalf("disabled webhook sent requests: %v", err)
	}
}
