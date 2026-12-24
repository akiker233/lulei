package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const smtpTestPassword = "fixture-smtp-authorisation"

func newSMTPFixture(t *testing.T, certificate tls.Certificate, mode string, rejectFirst bool) (smtpSender, <-chan string) {
	t.Helper()
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	messages := make(chan string, 8)
	var attempts atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		reject := attempts.Add(1) == 1 && rejectFirst
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(3 * time.Second))
			serveSMTPFixture(server, certificate, mode, reject, messages)
		}()
		return client, nil
	}
	return smtpSender{dial: dial, roots: roots}, messages
}

func serveSMTPFixture(conn net.Conn, cert tls.Certificate, mode string, reject bool, messages chan<- string) {
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	encrypted := mode == "tls"
	if encrypted {
		conn = tls.Server(conn, config)
	}
	if _, err := io.WriteString(conn, "220 test SMTP ready\r\n"); err != nil {
		return
	}
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimSpace(line)
		command, arg, _ := strings.Cut(line, " ")
		reply := "500 unexpected command\r\n"
		switch command {
		case "EHLO":
			switch {
			case encrypted:
				reply = "250-test\r\n250 AUTH PLAIN\r\n"
			case mode == "starttls":
				reply = "250-test\r\n250 STARTTLS\r\n"
			default:
				reply = "250-test\r\n250 AUTH PLAIN\r\n"
			}
		case "STARTTLS":
			if _, err := io.WriteString(conn, "220 Start TLS\r\n"); err != nil {
				return
			}
			conn = tls.Server(conn, config)
			r = bufio.NewReader(conn)
			encrypted = true
			continue
		case "AUTH":
			payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(arg, "PLAIN "))
			if !encrypted || err != nil || string(payload) != "\x00fixture-user\x00"+smtpTestPassword {
				reply = "535 rejected\r\n"
			} else {
				reply = "235 authenticated\r\n"
			}
		case "MAIL", "RCPT":
			reply = "250 accepted\r\n"
		case "DATA":
			if reject {
				reply = "451 try again later\r\n"
				break
			}
			if _, err := io.WriteString(conn, "354 send message\r\n"); err != nil {
				return
			}
			data, err := textproto.NewReader(r).ReadDotBytes()
			if err != nil {
				return
			}
			messages <- string(data)
			reply = "250 queued\r\n"
		case "QUIT":
			_, _ = io.WriteString(conn, "221 bye\r\n")
			return
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

func TestSMTPDeliveryChannels(t *testing.T) {
	for _, mode := range []string{"tls", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			root := t.TempDir()
			db, err := openDB(filepath.Join(root, "sites.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var webhookCalls atomic.Int32
			webhook := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				webhookCalls.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer webhook.Close()
			sender, messages := newSMTPFixture(t, webhook.TLS.Certificates[0], mode, true)
			email := smtpSettings{Host: "example.com", Port: 465, Mode: mode, Username: "fixture-user",
				Password: smtpTestPassword, From: "sender@example.com", To: "receiver@example.com"}
			if err := storeAlertSettings(ctx, db, "json", webhook.URL); err != nil {
				t.Fatal(err)
			}
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := storeSMTPSettings(ctx, tx, defaultSMTPSettings(), email); err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			now := time.Date(2026, time.January, 15, 12, 0, 0, 0, time.Local)
			if _, err := db.Exec("INSERT INTO traffic_budgets(site_id,quota,bill_day,mode,path,rate,prior,prior_cycle) VALUES(0,?,1,'alert','',0,?,?)",
				500*gb, 375*gb, budgetCycle(now, 1)); err != nil {
				t.Fatal(err)
			}
			a := alerts{db: db, root: root, client: webhook.Client(), smtp: sender}
			var retry alertRetries
			if err := a.dispatch(ctx, now, &retry); err == nil || !strings.Contains(err.Error(), "451") {
				t.Fatalf("expected an SMTP retry: %v", err)
			}
			if _, err := db.Exec("UPDATE traffic_budgets SET prior=? WHERE site_id=0", 425*gb); err != nil {
				t.Fatal(err)
			}
			if err := a.dispatch(ctx, now.Add(time.Minute), &retry); err != nil {
				t.Fatal(err)
			}
			if webhookCalls.Load() != 2 || len(messages) != 0 {
				t.Fatal("SMTP backoff should not delay a new Webhook alert")
			}
			now = now.Add(5 * time.Minute)
			if err := a.dispatch(ctx, now, &retry); err != nil {
				t.Fatal(err)
			}
			if err := a.dispatch(ctx, now, &retry); err != nil {
				t.Fatal(err)
			}
			if webhookCalls.Load() != 2 || len(messages) != 1 {
				t.Fatal("retrying SMTP should not repeat a delivered Webhook")
			}
			message, err := mail.ReadMessage(strings.NewReader(<-messages))
			if err != nil {
				t.Fatal(err)
			}
			subject, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
			body, bodyErr := io.ReadAll(quotedprintable.NewReader(message.Body))
			if err != nil || bodyErr != nil || subject != "[路垒] 流量预算达到阈值" ||
				message.Header.Get("To") != "<receiver@example.com>" || !strings.Contains(string(body), "85%") {
				t.Fatal("message lost its recipients, UTF-8 subject or alert text")
			}
			if err := storeAlertSettings(ctx, db, "json", ""); err != nil {
				t.Fatal(err)
			}
			if err := a.dispatch(ctx, now, &retry); err != nil || len(messages) != 0 {
				t.Fatal("disabling Webhook re-sent an existing SMTP alert")
			}
		})
	}
}

func TestSMTPRequiresEncryption(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	for _, mode := range []string{"plain", "tls"} {
		t.Run(mode, func(t *testing.T) {
			sender, messages := newSMTPFixture(t, server.TLS.Certificates[0], mode, false)
			settings := smtpSettings{Host: "example.com", Port: 587, Mode: "starttls", Username: "fixture-user",
				Password: smtpTestPassword, From: "sender@example.com", To: "receiver@example.com"}
			if mode == "tls" {
				settings.Host, settings.Mode = "wrong.example.org", "tls"
			}
			err := sender.send(t.Context(), settings, alertMessage{Title: "test"})
			if err == nil || len(messages) != 0 {
				t.Fatal("SMTP must reject a plaintext server and a certificate for the wrong host")
			}
		})
	}
}
