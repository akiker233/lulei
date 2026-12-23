package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"time"
)

//go:embed deploy/openresty.conf.tmpl
var nginxConfig string

//go:embed deploy/guard.lua
var guardLua []byte

//go:embed deploy/operations.lua
var operationsLua []byte

var edgeTemplate = template.Must(template.New("openresty").Funcs(template.FuncMap{
	"quotePath": func(parts ...string) (string, error) {
		value := filepath.ToSlash(filepath.Join(parts...))
		if strings.ContainsAny(value, "\"$\r\n\x00") {
			return "", fmt.Errorf("unsupported character in file path")
		}
		return "\"" + value + "\"", nil
	},
	"https":     func(origin string) bool { return strings.HasPrefix(origin, "https://") },
	"rateBytes": func(kib int) int { return kib * 1024 },
	"jsonRules": func(rules any) string {
		data, _ := json.Marshal(rules)
		if string(data) == "null" {
			return "[]"
		}
		return string(data)
	},
	"serverName": func(domain string) string {
		if strings.HasPrefix(domain, "*.") {
			return `"~^[a-z0-9-]+[.]` + strings.ReplaceAll(domain[2:], ".", "[.]") + `$"`
		}
		return domain
	},
	"certDir": func(root string, site Site) string {
		if site.CertificateID != "" {
			return certificateDirectory(root, site.CertificateID, site.CertificateGeneration)
		}
		return filepath.Join(root, "tls", strings.Replace(site.Domain, "*.", "_wildcard.", 1))
	},
}).Parse(nginxConfig))

type edgeSettings struct {
	StaticRoots                               []string
	Root, CAFile                              string
	HTTPListen, TLSListen                     string
	HTTPPort, TLSPort, ControlPort, AdminPort int
	IPv6                                      bool
}

type edge struct {
	edgeSettings
	binary     string
	done       chan error
	controlKey string
}

func (e *edge) config(sites []Site, revision string) ([]byte, error) {
	active := make([]Site, 0, len(sites))
	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		if err := site.validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", site.Domain, err)
		}
		if site.StaticRoot != "" {
			dir, err := resolveStaticRoot(site.StaticRoot, e.StaticRoots)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", site.Domain, err)
			}
			site.StaticRoot = dir
			active = append(active, site)
			continue
		}
		origin := strings.TrimPrefix(strings.TrimPrefix(site.Origin, "https://"), "http://")
		host, port, err := net.SplitHostPort(origin)
		if err != nil {
			host = strings.Trim(origin, "[]")
			port = "80"
			if strings.HasPrefix(site.Origin, "https://") {
				port = "443"
			}
		}
		for _, published := range sites {
			if published.Enabled && published.matchesHost(host) {
				return nil, fmt.Errorf("源站 %s 已在面板中配置为入口域名，请使用独立的源站地址", host)
			}
		}
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			p, _ := strconv.Atoi(port)
			if p == e.HTTPPort || p == e.TLSPort || p == e.ControlPort || p == e.AdminPort {
				return nil, fmt.Errorf("源站端口 %d 与路垒自身端口冲突", p)
			}
		}
		if strings.HasPrefix(site.Origin, "https://") && e.CAFile == "" {
			return nil, errors.New("请先通过 LULEI_CA_FILE 指定源站证书信任库")
		}
		active = append(active, site)
	}
	hasTLS := false
	for _, site := range active {
		hasTLS = hasTLS || site.TLS
	}
	suffix := ""
	if e.TLSPort != 443 {
		suffix = ":" + strconv.Itoa(e.TLSPort)
	}
	var config bytes.Buffer
	err := edgeTemplate.Execute(&config, struct {
		edgeSettings
		Sites                []Site
		Revision, HTTPSuffix string
		HasTLS               bool
		ControlKey           string
	}{e.edgeSettings, active, revision, suffix, hasTLS, e.controlKey})
	return config.Bytes(), err
}

func resolveStaticRoot(dir string, allowed []string) (string, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("静态目录不可访问: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", errors.New("静态源站必须是可访问的目录")
	}
	for _, root := range allowed {
		if !filepath.IsAbs(root) {
			continue
		}
		base, err := filepath.EvalSymlinks(root)
		if err != nil || filepath.Dir(base) == base {
			continue
		}
		rel, err := filepath.Rel(base, resolved)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", errors.New("静态目录必须位于允许发布的目录中，请检查 LULEI_STATIC_ROOTS")
}

func (e *edge) command(ctx context.Context, file string, args ...string) *exec.Cmd {
	prefix := filepath.ToSlash(e.Root) + "/"
	return exec.CommandContext(ctx, e.binary, append([]string{"-p", prefix, "-c", file}, args...)...)
}

func (e *edge) validate(file string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := e.command(ctx, file, "-t").CombinedOutput()
	if err != nil {
		return fmt.Errorf("OpenResty 配置检查失败: %w\n%s", err, out)
	}
	return nil
}

func (e *edge) writeCandidate(sites []Site, revision string) (string, error) {
	config, err := e.config(sites, revision)
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp(e.Root, "edge-*.conf")
	if err != nil {
		return "", err
	}
	name := file.Name()
	_, writeErr := file.Write(config)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	if err := e.validate(filepath.Base(name)); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func (e *edge) signal(signal string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := e.command(ctx, "edge.conf", "-s", signal).CombinedOutput()
	if err != nil {
		return fmt.Errorf("OpenResty %s: %w\n%s", signal, err, out)
	}
	return nil
}

func (e *edge) await(revision string) error {
	client := &http.Client{Timeout: 400 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	url := fmt.Sprintf("http://127.0.0.1:%d/revision", e.ControlPort)
	deadline := time.Now().Add(6 * time.Second)
	matches := 0
	for time.Now().Before(deadline) {
		current := false
		if res, err := client.Get(url); err == nil {
			body, readErr := io.ReadAll(io.LimitReader(res.Body, 128))
			_ = res.Body.Close()
			current = readErr == nil && res.StatusCode == 200 && string(body) == revision
		}
		if current {
			// Give the previous worker time to release its listening sockets.
			matches++
			if matches == 3 {
				return nil
			}
		} else {
			matches = 0
		}
		time.Sleep(80 * time.Millisecond)
	}
	return errors.New("等待 OpenResty 应用配置超时，请查看服务日志")
}

func (e *edge) start(sites []Site) error {
	e.controlKey = rand.Text()
	for _, dir := range []string{"logs", "cache", "tls", "acme"} {
		if err := os.MkdirAll(filepath.Join(e.Root, dir), 0750); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(e.Root, "guard.lua"), guardLua, 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(e.Root, "operations.lua"), operationsLua, 0600); err != nil {
		return err
	}
	revision := strconv.FormatInt(time.Now().UnixNano(), 10)
	candidate, err := e.writeCandidate(sites, revision)
	if err != nil {
		return err
	}
	defer os.Remove(candidate)
	if err := os.Rename(candidate, filepath.Join(e.Root, "edge.conf")); err != nil {
		return err
	}
	cmd := e.command(context.Background(), "edge.conf", "-g", "daemon off;")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	e.done = make(chan error, 1)
	go func() { e.done <- cmd.Wait(); close(e.done) }()
	if err := e.await(revision); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	return nil
}

// Apply a staged database change. SQLite is the source for rebuilding the edge on restart.
func (e *edge) publish(sites []Site, commit func() error) error {
	revision := strconv.FormatInt(time.Now().UnixNano(), 10)
	candidate, err := e.writeCandidate(sites, revision)
	if err != nil {
		return err
	}
	defer os.Remove(candidate)
	live := filepath.Join(e.Root, "edge.conf")
	previous, err := os.ReadFile(live)
	if err != nil {
		return err
	}
	if err := os.Rename(candidate, live); err != nil {
		return err
	}
	rollback := func(cause error) error {
		old, err := os.CreateTemp(e.Root, "rollback-*.conf")
		if err != nil {
			return errors.Join(cause, err)
		}
		defer os.Remove(old.Name())
		_, writeErr := old.Write(previous)
		err = errors.Join(writeErr, old.Close())
		if err == nil {
			err = os.Rename(old.Name(), live)
		}
		if err == nil {
			err = e.signal("reload")
		}
		return errors.Join(cause, err)
	}
	if err := e.signal("reload"); err != nil {
		return rollback(err)
	}
	if err := e.await(revision); err != nil {
		return rollback(err)
	}
	if err := commit(); err != nil {
		return rollback(err)
	}
	return nil
}
