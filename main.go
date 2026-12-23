package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func portEnv(name, fallback string) (int, error) {
	port, err := strconv.Atoi(env(name, fallback))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("%s must be a port from 1 to 65535", name)
	}
	return port, nil
}

func run() error {
	password := os.Getenv("LULEI_ADMIN_PASSWORD")
	if len(password) < 16 {
		return errors.New("请设置至少 16 个字符的 LULEI_ADMIN_PASSWORD")
	}
	binary, err := exec.LookPath(env("LULEI_OPENRESTY", "openresty"))
	if err != nil {
		return fmt.Errorf("找不到 OpenResty，请设置 LULEI_OPENRESTY: %w", err)
	}
	root, err := filepath.Abs(env("LULEI_DATA", "data"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0750); err != nil {
		return err
	}
	httpPort, httpErr := portEnv("LULEI_HTTP_PORT", "80")
	tlsPort, tlsErr := portEnv("LULEI_HTTPS_PORT", "443")
	controlPort, controlErr := portEnv("LULEI_CONTROL_PORT", "9081")
	adminPort, adminErr := portEnv("LULEI_ADMIN_PORT", "8090")
	if err := errors.Join(httpErr, tlsErr, controlErr, adminErr); err != nil {
		return err
	}
	ports := map[int]bool{httpPort: true, tlsPort: true, controlPort: true, adminPort: true}
	if len(ports) != 4 {
		return errors.New("HTTP、HTTPS、控制接口和面板需要不同端口")
	}
	adminBind := env("LULEI_ADMIN_BIND", "127.0.0.1")
	adminIP := net.ParseIP(adminBind)
	if adminIP == nil || adminIP.To4() == nil {
		return errors.New("LULEI_ADMIN_BIND 必须是 IPv4 地址")
	}
	adminHost := strings.ToLower(strings.TrimSpace(os.Getenv("LULEI_ADMIN_HOST")))
	if adminHost != "" && net.ParseIP(adminHost) == nil && !validDomain(adminHost) {
		return errors.New("LULEI_ADMIN_HOST 必须是访问面板所用的 IP 或域名，不带端口")
	}
	adminCert, adminKey := os.Getenv("LULEI_ADMIN_TLS_CERT"), os.Getenv("LULEI_ADMIN_TLS_KEY")
	if !adminIP.IsLoopback() && (adminHost == "" || adminCert == "" || adminKey == "") {
		return errors.New("对外监听管理面板需要设置 LULEI_ADMIN_HOST、LULEI_ADMIN_TLS_CERT 和 LULEI_ADMIN_TLS_KEY")
	}
	if (adminCert == "") != (adminKey == "") {
		return errors.New("管理面板的 TLS 证书和私钥必须一起设置")
	}
	var adminTLS *tls.Config
	if adminCert != "" {
		cert, err := tls.LoadX509KeyPair(adminCert, adminKey)
		if err != nil {
			return fmt.Errorf("读取面板证书: %w", err)
		}
		if adminHost != "" {
			if err := cert.Leaf.VerifyHostname(adminHost); err != nil {
				return fmt.Errorf("面板证书与访问地址不匹配: %w", err)
			}
		}
		adminTLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	bind := env("LULEI_BIND", "0.0.0.0")
	ip := net.ParseIP(bind)
	if ip == nil || ip.To4() == nil {
		return errors.New("LULEI_BIND 必须是 IPv4 地址")
	}
	ipv6, err := strconv.ParseBool(env("LULEI_IPV6", "false"))
	if err != nil {
		return fmt.Errorf("LULEI_IPV6: %w", err)
	}
	ca := os.Getenv("LULEI_CA_FILE")
	if ca == "" {
		for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
			if _, err := os.Stat(path); err == nil {
				ca = path
				break
			}
		}
	}
	if ca != "" {
		ca, err = filepath.Abs(ca)
		if err != nil {
			return err
		}
	}

	db, err := openDB(filepath.Join(root, "sites.sqlite"))
	if err != nil {
		return err
	}
	defer db.Close()
	sites, err := listSites(context.Background(), db)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(adminIP.String(), strconv.Itoa(adminPort)))
	if err != nil {
		return fmt.Errorf("打开管理端口: %w", err)
	}
	defer listener.Close()

	edge := &edge{binary: binary, edgeSettings: edgeSettings{
		Root: root, CAFile: ca, IPv6: ipv6, HTTPPort: httpPort, TLSPort: tlsPort,
		StaticRoots: filepath.SplitList(env("LULEI_STATIC_ROOTS", "/srv/www"+string(os.PathListSeparator)+"/var/www")),
		HTTPListen:  net.JoinHostPort(ip.String(), strconv.Itoa(httpPort)),
		TLSListen:   net.JoinHostPort(ip.String(), strconv.Itoa(tlsPort)),
		ControlPort: controlPort, AdminPort: adminPort,
	}}
	acme, err := newACMEManager(db, root)
	if err != nil {
		return err
	}
	if err := edge.start(sites); err != nil {
		return err
	}
	notifier := &alerts{db: db, root: root, client: webhookClient(), wake: make(chan struct{}, 1)}
	ops := &operations{db: db, edge: edge, alerts: notifier}
	server := &http.Server{
		Handler: newPanel(db, edge, password, adminHost, ops, acme), TLSConfig: adminTLS,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second, WriteTimeout: 50 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go ops.run(ctx)
	go acme.run(ctx)
	go notifier.run(ctx)
	serveErr := make(chan error, 1)
	scheme := "http"
	if adminTLS != nil {
		scheme = "https"
		go func() { serveErr <- server.ServeTLS(listener, "", "") }()
	} else {
		go func() { serveErr <- server.Serve(listener) }()
	}
	log.Printf("路垒管理面板 %s://%s", scheme, listener.Addr())
	select {
	case <-ctx.Done():
	case err := <-edge.done:
		_ = server.Close()
		return fmt.Errorf("OpenResty 非预期退出: %v", err)
	case err = <-serveErr:
	}
	stop()

	shutdown, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
	if err := edge.signal("quit"); err != nil {
		return err
	}
	select {
	case <-edge.done:
	case <-shutdown.Done():
		return errors.New("等待 OpenResty 退出超时")
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		log.Fatal(strings.TrimSpace(err.Error()))
	}
}
