package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const smtpDeliveryPrefix = "smtp:"

type smtpSettings struct {
	Host, Mode, Username, Password, From, To, Status string
	Port                                             int
	Checked, Revision                                int64
}

func defaultSMTPSettings() smtpSettings {
	return smtpSettings{Mode: "tls", Port: 465}
}

func readSMTPSettings(ctx context.Context, db queryRower) (smtpSettings, error) {
	s := defaultSMTPSettings()
	err := db.QueryRowContext(ctx, "SELECT host,port,mode,username,password,sender,recipient,status,checked,revision FROM alert_smtp WHERE id=1").
		Scan(&s.Host, &s.Port, &s.Mode, &s.Username, &s.Password, &s.From, &s.To, &s.Status, &s.Checked, &s.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	return s, err
}

func storeSMTPSettings(ctx context.Context, tx *sql.Tx, previous, s smtpSettings) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO alert_smtp(id,host,port,mode,username,password,sender,recipient,status,checked,revision)
		VALUES(1,?,?,?,?,?,?,?,'',0,1) ON CONFLICT(id) DO UPDATE SET
		host=excluded.host,port=excluded.port,mode=excluded.mode,username=excluded.username,password=excluded.password,
		sender=excluded.sender,recipient=excluded.recipient,status='',checked=0,revision=alert_smtp.revision+1
		WHERE (alert_smtp.host, alert_smtp.port, alert_smtp.mode, alert_smtp.username, alert_smtp.password, alert_smtp.sender, alert_smtp.recipient)
		<> (excluded.host, excluded.port, excluded.mode, excluded.username, excluded.password, excluded.sender, excluded.recipient)`,
		s.Host, s.Port, s.Mode, s.Username, s.Password, s.From, s.To); err != nil {
		return err
	}
	if s.To != previous.To {
		_, err := tx.ExecContext(ctx, "DELETE FROM alert_deliveries WHERE key LIKE ?", smtpDeliveryPrefix+"%")
		return err
	}
	return nil
}

func validSMTPAddress(value string) bool {
	if len(value) > 254 || strings.IndexFunc(value, func(r rune) bool { return r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return false
	}
	a, err := mail.ParseAddress(value)
	return err == nil && a.Address == value && a.Name == "" && strings.Contains(value, "@")
}

func validateSMTPSettings(s smtpSettings) error {
	if !validDomain(s.Host) {
		return errors.New("请输入 SMTP 服务器域名，例如 smtp.example.com")
	}
	if s.Port < 1 || s.Port > 65535 || (s.Mode != "tls" && s.Mode != "starttls") {
		return errors.New("请输入有效的 SMTP 端口，并选择 TLS 或 STARTTLS")
	}
	if s.Username == "" || len(s.Username) > 254 || s.Password == "" || len(s.Password) > 512 ||
		strings.ContainsFunc(s.Username+s.Password, unicode.IsControl) {
		return errors.New("请输入 SMTP 登录账号和授权码")
	}
	if !validSMTPAddress(s.From) || !validSMTPAddress(s.To) {
		return errors.New("请输入有效的发件人和收件人邮箱地址")
	}
	return nil
}

type smtpSender struct {
	dial  func(context.Context, string, string) (net.Conn, error)
	roots *x509.CertPool
}

func smtpError(stage string, err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) && reply.Code >= 400 && reply.Code <= 599 {
		return fmt.Errorf("%s（SMTP %d）", stage, reply.Code)
	}
	return errors.New(stage)
}

func (sender smtpSender) send(ctx context.Context, s smtpSettings, m alertMessage) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	dial := sender.dial
	if dial == nil {
		dial = dialAlertDestination
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
	if err != nil {
		return errors.New("无法连接 SMTP 服务器，请检查地址、端口和网络")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return errors.New("无法设置 SMTP 连接超时")
	}
	tlsConfig := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12, RootCAs: sender.roots}
	var stream net.Conn = conn
	if s.Mode == "tls" {
		secure := tls.Client(conn, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			return errors.New("SMTP TLS 握手失败，请检查加密方式和服务器证书")
		}
		stream = secure
	}
	client, err := smtp.NewClient(stream, s.Host)
	if err != nil {
		return smtpError("SMTP 服务器未正常响应", err)
	}
	defer client.Close()
	if s.Mode == "starttls" {
		if enabled, _ := client.Extension("STARTTLS"); !enabled {
			return errors.New("SMTP 服务器未提供 STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return smtpError("SMTP STARTTLS 失败，请检查服务器证书", err)
		}
	}
	if err := client.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
		return smtpError("SMTP 登录失败，请检查账号和授权码", err)
	}
	if err := client.Mail(s.From); err != nil {
		return smtpError("SMTP 服务器拒绝发件人", err)
	}
	if err := client.Rcpt(s.To); err != nil {
		return smtpError("SMTP 服务器拒绝收件人", err)
	}
	body, err := smtpMessage(s, m)
	if err != nil {
		return err
	}
	data, err := client.Data()
	if err != nil {
		return smtpError("SMTP 服务器拒绝写入邮件", err)
	}
	if _, err := data.Write(body); err != nil {
		return smtpError("写入邮件失败", err)
	}
	if err := data.Close(); err != nil {
		return smtpError("SMTP 服务器未接受邮件", err)
	}
	// Once DATA is accepted, a disconnect while quitting must not cause another delivery.
	_ = client.Quit()
	return nil
}

func smtpMessage(s smtpSettings, m alertMessage) ([]byte, error) {
	var payload bytes.Buffer
	_, domain, _ := strings.Cut(s.From, "@")
	fmt.Fprintf(&payload, "From: <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n",
		s.From, s.To, mime.BEncoding.Encode("UTF-8", "[路垒] "+m.Title), time.Now().UTC().Format(time.RFC1123Z), rand.Text(), domain)
	payload.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	text := quotedprintable.NewWriter(&payload)
	if _, err := io.WriteString(text, m.Message+"\n"); err != nil {
		return nil, err
	}
	if err := text.Close(); err != nil {
		return nil, err
	}
	return payload.Bytes(), nil
}

func (a *alerts) recordSMTPStatus(ctx context.Context, s smtpSettings, status string) error {
	_, err := a.db.ExecContext(ctx, "UPDATE alert_smtp SET status=?,checked=? WHERE id=1 AND revision=?",
		status, time.Now().Unix(), s.Revision)
	return err
}

func (a *alerts) deliverSMTP(ctx context.Context, s smtpSettings, m alertMessage, key string, now time.Time) error {
	if err := a.smtp.send(ctx, s, m); err != nil {
		return errors.Join(err, a.recordSMTPStatus(ctx, s, err.Error()))
	}
	if _, err := a.db.ExecContext(ctx, `INSERT OR IGNORE INTO alert_deliveries(key,sent)
		SELECT ?,? WHERE EXISTS(SELECT 1 FROM alert_smtp WHERE id=1 AND revision=?)`, key, now.Unix(), s.Revision); err != nil {
		return err
	}
	return a.recordSMTPStatus(ctx, s, "邮件已提交到 SMTP 服务器")
}
