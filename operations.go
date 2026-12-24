package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

func migrateOperations(tx *sql.Tx) error {
	_, err := tx.Exec(`
		CREATE TABLE IF NOT EXISTS path_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, path TEXT NOT NULL,
			mode TEXT NOT NULL, maximum INTEGER NOT NULL, seconds INTEGER NOT NULL,
			ban INTEGER NOT NULL, allow_ips TEXT NOT NULL, UNIQUE(site_id,path)
		);
		CREATE TABLE IF NOT EXISTS security_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT, generation TEXT NOT NULL, seq INTEGER NOT NULL,
			at INTEGER NOT NULL, kind TEXT NOT NULL, ban_key TEXT NOT NULL, rule TEXT NOT NULL,
			site_id INTEGER NOT NULL, client TEXT NOT NULL, host TEXT NOT NULL, path TEXT NOT NULL,
			until_time INTEGER NOT NULL, UNIQUE(generation,seq)
		);
		CREATE TABLE IF NOT EXISTS traffic_daily (
			site_id INTEGER NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY(site_id,day)
		);
		CREATE TABLE IF NOT EXISTS traffic_cursors (
			site_id INTEGER PRIMARY KEY, source TEXT NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS traffic_budgets (
			site_id INTEGER PRIMARY KEY, quota INTEGER NOT NULL, bill_day INTEGER NOT NULL,
			mode TEXT NOT NULL, path TEXT NOT NULL, rate INTEGER NOT NULL,
			prior INTEGER NOT NULL, prior_cycle TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS traffic_limits (
			id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, path TEXT NOT NULL,
			per_ip INTEGER NOT NULL, shared INTEGER NOT NULL, seconds INTEGER NOT NULL, UNIQUE(site_id,path)
		);
		CREATE TABLE IF NOT EXISTS alert_settings (
			id INTEGER PRIMARY KEY CHECK(id=1), url TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, checked INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS alert_deliveries (
			key TEXT PRIMARY KEY, sent INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS alert_smtp (
			id INTEGER PRIMARY KEY CHECK(id=1), host TEXT NOT NULL, port INTEGER NOT NULL, mode TEXT NOT NULL,
			username TEXT NOT NULL, password TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL,
			status TEXT NOT NULL, checked INTEGER NOT NULL, revision INTEGER NOT NULL
		);
	`)
	return err
}

type pathRule struct {
	ID      int64    `json:"id"`
	Site    int64    `json:"-"`
	Path    string   `json:"path"`
	Mode    string   `json:"mode"`
	Maximum int      `json:"maximum"`
	Window  int      `json:"window"`
	Ban     int      `json:"ban"`
	Allow   []string `json:"allow,omitempty"`
}

var policyPathPattern = regexp.MustCompile(`^/[a-zA-Z0-9_./~-]*$`)

func policyPath(input string) (string, error) {
	value := strings.TrimSpace(input)
	if len(value) > 160 || !policyPathPattern.MatchString(value) ||
		(value != "/" && path.Clean(value) != strings.TrimSuffix(value, "/")) {
		return "", errors.New("请输入规范的路径前缀，例如 /api/search")
	}
	return path.Clean(value), nil
}

func listPathRules(ctx context.Context, db siteReader) ([]pathRule, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,site_id,path,mode,maximum,seconds,ban,allow_ips
		FROM path_rules ORDER BY length(path) DESC,path,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var rules []pathRule
	for rows.Next() {
		var r pathRule
		var list string
		if err := rows.Scan(&r.ID, &r.Site, &r.Path, &r.Mode, &r.Maximum, &r.Window, &r.Ban, &list); err != nil {
			return nil, err
		}
		r.Allow = strings.Fields(list)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

func parseAllowedIPs(value string) ([]string, error) {
	var addresses []string
	for _, part := range strings.Fields(strings.ReplaceAll(value, ",", " ")) {
		ip, err := netip.ParseAddr(part)
		if err != nil || ip.Zone() != "" || len(addresses) >= 32 {
			return nil, errors.New("白名单最多填写 32 个 IPv4 或 IPv6 地址，用逗号分隔")
		}
		addresses = append(addresses, ip.Unmap().String())
	}
	return addresses, nil
}

type securityEvent struct {
	ID     int64  `json:"-"`
	Seq    int64  `json:"seq"`
	At     int64  `json:"at"`
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Rule   string `json:"rule"`
	Site   int64  `json:"site"`
	Client string `json:"client"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Until  int64  `json:"until_time"`
	Active bool   `json:"-"`
}

type edgeOperationsRequest struct {
	Action string                     `json:"action"`
	After  int64                      `json:"after,omitempty"`
	Sites  []int64                    `json:"sites,omitempty"`
	Key    string                     `json:"key,omitempty"`
	Rules  map[string]budgetDirective `json:"rules,omitempty"`
}

type edgeOperationsSnapshot struct {
	Seq    int64            `json:"seq"`
	Totals map[string]int64 `json:"totals"`
	Events []securityEvent  `json:"events"`
}

func (e *edge) requestOperations(ctx context.Context, input edgeOperationsRequest, output *edgeOperationsSnapshot) error {
	// Send an empty object when clearing all active actions.
	var body []byte
	if input.Action == "budgets" && len(input.Rules) == 0 {
		body = []byte(`{"action":"budgets","rules":{}}`)
	} else {
		var err error
		body, err = json.Marshal(input)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		fmt.Sprintf("http://127.0.0.1:%d/operations", e.ControlPort), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Lulei-Control", e.controlKey)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 3 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if output == nil && res.StatusCode == http.StatusNoContent {
		return nil
	}
	if output == nil || res.StatusCode != http.StatusOK {
		return fmt.Errorf("OpenResty 统计接口返回 HTTP %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(output)
}

type operations struct {
	db     *sql.DB
	edge   *edge
	alerts *alerts
	mu     sync.Mutex
	seq    int64
	state  string
}

func (o *operations) run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		tick, cancel := context.WithTimeout(ctx, 7*time.Second)
		if err := o.sample(tick); err != nil && ctx.Err() == nil {
			log.Printf("统计与预算更新失败: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (o *operations) sample(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	rows, err := o.db.QueryContext(ctx, "SELECT id FROM sites WHERE enabled = 1")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return err
	}
	var snapshot edgeOperationsSnapshot
	if err := o.edge.requestOperations(ctx, edgeOperationsRequest{Action: "read", After: o.seq, Sites: ids}, &snapshot); err != nil {
		return err
	}
	now := time.Now()
	day := now.Format(time.DateOnly)
	if err := o.storeSample(ctx, now, day, snapshot); err != nil {
		return err
	}
	o.seq = snapshot.Seq
	budgets, _, err := readBudgets(ctx, o.db, now)
	if err != nil {
		return err
	}
	directives := budgetDirectives(budgets)
	if err := o.edge.requestOperations(ctx, edgeOperationsRequest{Action: "budgets", Rules: directives}, nil); err != nil {
		return err
	}
	if state := budgets[0].State; state != o.state {
		o.state = state
		if state == "告警" || state == "已达降级阈值" {
			log.Printf("VPS 流量预算 %s，计费周期用量 %.3f GB", state, budgets[0].UsedGB())
		}
	}
	return nil
}

func (o *operations) storeSample(ctx context.Context, now time.Time, day string, snapshot edgeOperationsSnapshot) error {
	tx, err := o.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if name, source, rx, out, err := networkCounters(); err == nil && name != "" {
		if err := saveTraffic(ctx, tx, day, 0, source, rx, out); err != nil {
			return err
		}
	}
	for key, total := range snapshot.Totals {
		id, err := strconv.ParseInt(key, 10, 64)
		if err != nil || id < 1 {
			continue
		}
		if err := saveTraffic(ctx, tx, day, id, o.edge.controlKey, total, 0); err != nil {
			return err
		}
	}
	for _, event := range snapshot.Events {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO security_events
			(generation,seq,at,kind,ban_key,rule,site_id,client,host,path,until_time)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, o.edge.controlKey, event.Seq, event.At, event.Kind,
			event.Key, event.Rule, event.Site, event.Client, event.Host, event.Path, event.Until)
		if err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM security_events WHERE at < ? OR id <=
		COALESCE((SELECT max(id) - 5000 FROM security_events), 0)`, now.AddDate(0, 0, -7).Unix())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM traffic_daily WHERE day < ?", now.AddDate(0, 0, -93).Format(time.DateOnly))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func saveTraffic(ctx context.Context, tx *sql.Tx, day string, id int64, source string, rx, out int64) error {
	var oldSource string
	var oldRx, oldTx int64
	err := tx.QueryRowContext(ctx, "SELECT source,rx,tx FROM traffic_cursors WHERE site_id=?", id).Scan(&oldSource, &oldRx, &oldTx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if oldSource == source && rx == oldRx && out == oldTx {
		return nil
	}
	var delta int64
	switch {
	case oldSource == source:
		if rx >= oldRx {
			delta += rx - oldRx
		}
		if out >= oldTx {
			delta += out - oldTx
		}
	case id != 0:
		delta = rx + out
	}
	if delta > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_daily(site_id,day,bytes) VALUES(?,?,?)
			ON CONFLICT(site_id,day) DO UPDATE SET bytes=bytes+excluded.bytes`, id, day, delta); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO traffic_cursors(site_id,source,rx,tx) VALUES(?,?,?,?)
		ON CONFLICT(site_id) DO UPDATE SET source=excluded.source,rx=excluded.rx,tx=excluded.tx`, id, source, rx, out)
	return err
}

func networkCounters() (name, source string, rx, tx int64, err error) {
	name = strings.TrimSpace(os.Getenv("LULEI_TRAFFIC_INTERFACE"))
	if name == "" {
		routes, readErr := os.ReadFile("/proc/net/route")
		if readErr != nil {
			err = readErr
			return
		}
		for _, line := range strings.Split(string(routes), "\n") {
			f := strings.Fields(line)
			if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
				name = f[0]
				break
			}
		}
	}
	boot, readErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if readErr != nil {
		err = readErr
		return
	}
	data, readErr := os.ReadFile("/proc/net/dev")
	if readErr != nil {
		err = readErr
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		device, fields, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(device) != name {
			continue
		}
		f := strings.Fields(fields)
		if len(f) >= 9 {
			rx, err = strconv.ParseInt(f[0], 10, 64)
			if err == nil {
				tx, err = strconv.ParseInt(f[8], 10, 64)
			}
			source = name + ":" + strings.TrimSpace(string(boot))
			return
		}
	}
	err = errors.New("未找到用于计量的网卡")
	return
}
