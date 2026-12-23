package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type operationsView struct {
	Section, Notice, Problem string
	Site                     int64
	Sites                    []Site
	Events                   []securityEvent
	Rules                    []pathRule
	Rule                     pathRule
	AllowText                string
	Budget                   trafficBudget
	Network, Cycle           string
	Budgets                  map[int64]trafficBudget
	Limits                   []trafficLimit
	Limit                    trafficLimit
	Alert                    alertSettings
	AlertEnabled             bool
	AlertTime                string
}

func requestedSite(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.URL.Query().Get("site"), 10, 64)
	return max(id, 0)
}

func (p *panel) operationsView(w http.ResponseWriter, r *http.Request, section string) (*operationsView, bool) {
	sites, err := listSites(r.Context(), p.db)
	if err != nil {
		http.Error(w, "无法读取站点", http.StatusInternalServerError)
		return nil, false
	}
	return &operationsView{Section: section, Sites: sites, Site: requestedSite(r)}, true
}

func (p *panel) securityPage(w http.ResponseWriter, r *http.Request) {
	view, ok := p.operationsView(w, r, "security")
	if !ok {
		return
	}
	rows, err := p.db.QueryContext(r.Context(), `SELECT id,at,kind,rule,site_id,client,host,path,until_time,generation
		FROM security_events WHERE (?=0 OR site_id=?) ORDER BY id DESC LIMIT 150`, view.Site, view.Site)
	if err != nil {
		http.Error(w, "无法读取安全事件", http.StatusInternalServerError)
		return
	}
	for rows.Next() {
		var e securityEvent
		var generation string
		if err := rows.Scan(&e.ID, &e.At, &e.Kind, &e.Rule, &e.Site, &e.Client,
			&e.Host, &e.Path, &e.Until, &generation); err != nil {
			_ = rows.Close()
			http.Error(w, "无法读取安全事件", http.StatusInternalServerError)
			return
		}
		e.Active = e.Kind == "block" && p.edge != nil && generation == p.edge.controlKey && e.Until > time.Now().Unix()
		view.Events = append(view.Events, e)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		http.Error(w, "无法读取安全事件", http.StatusInternalServerError)
		return
	}
	if r.URL.Query().Get("released") == "1" {
		view.Notice = "封禁和对应计数已清除。"
	}
	p.render(w, r, http.StatusOK, page{Ops: view})
}

func (p *panel) releaseBan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if err != nil || id < 1 {
		http.Error(w, "事件编号无效", http.StatusBadRequest)
		return
	}
	o := p.ops
	o.mu.Lock()
	defer o.mu.Unlock()
	var key string
	err = p.db.QueryRowContext(r.Context(), `SELECT ban_key FROM security_events
		WHERE id=? AND generation=? AND until_time>?`, id, o.edge.controlKey, time.Now().Unix()).Scan(&key)
	if err != nil {
		http.Error(w, "这个封禁已失效", http.StatusConflict)
		return
	}
	if err = o.edge.requestOperations(r.Context(), edgeOperationsRequest{Action: "release", Key: key}, nil); err == nil {
		_, err = p.db.ExecContext(r.Context(), "UPDATE security_events SET until_time=0 WHERE generation=? AND ban_key=?",
			o.edge.controlKey, key)
	}
	if err != nil {
		http.Error(w, "解封失败，请重试", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/security?released=1", http.StatusSeeOther)
}

func (p *panel) protectionPage(w http.ResponseWriter, r *http.Request) {
	p.renderProtection(w, r, http.StatusOK, pathRule{}, "")
}

func (p *panel) renderProtection(w http.ResponseWriter, r *http.Request, status int, input pathRule, problem string) {
	view, ok := p.operationsView(w, r, "protection")
	if !ok {
		return
	}
	if input.Site != 0 {
		view.Site = input.Site
	}
	if view.Site == 0 && len(view.Sites) != 0 {
		view.Site = view.Sites[0].ID
	}
	view.Rule = pathRule{Site: view.Site, Maximum: 30, Window: 10, Ban: 120, Mode: "observe"}
	for _, s := range view.Sites {
		if s.ID == view.Site {
			view.Rules = s.PathRules
			break
		}
	}
	if edit, _ := strconv.ParseInt(r.URL.Query().Get("edit"), 10, 64); edit > 0 {
		for _, rule := range view.Rules {
			if rule.ID == edit {
				view.Rule = rule
				break
			}
		}
	}
	if problem != "" {
		view.Rule, view.Problem = input, problem
	}
	view.AllowText = strings.Join(view.Rule.Allow, ", ")
	if r.URL.Query().Get("saved") == "1" {
		view.Notice = "路径规则已更新。"
	}
	p.render(w, r, status, page{Ops: view})
}

func (p *panel) savePathRule(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm.Get
	site, _ := strconv.ParseInt(form("site"), 10, 64)
	id, _ := strconv.ParseInt(form("id"), 10, 64)
	maximum, _ := strconv.Atoi(form("max_requests"))
	window, _ := strconv.Atoi(form("window"))
	ban, _ := strconv.Atoi(form("ban"))
	rule := pathRule{ID: id, Site: site, Path: form("path"), Mode: form("mode"), Maximum: maximum, Window: window, Ban: ban}
	prefix, err := policyPath(rule.Path)
	if err != nil {
		p.renderProtection(w, r, http.StatusBadRequest, rule, err.Error())
		return
	}
	rule.Path = prefix
	rule.Allow, err = parseAllowedIPs(form("allow_ips"))
	if err != nil || site < 1 || id < 0 || (rule.Mode != "observe" && rule.Mode != "block") ||
		maximum < 1 || maximum > 100000 || window < 1 || window > 300 || ban < 5 || ban > 86400 {
		problem := "请检查站点、模式和防护阈值。"
		if err != nil {
			problem = err.Error()
		}
		p.renderProtection(w, r, http.StatusBadRequest, rule, problem)
		return
	}
	err = p.change(func(ctx context.Context, tx *sql.Tx) error {
		var exists, count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sites WHERE id=?", site).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return errors.New("找不到站点")
		}
		args := []any{rule.Path, rule.Mode, rule.Maximum, rule.Window, rule.Ban, strings.Join(rule.Allow, " ")}
		if id != 0 {
			return requireSite(tx.ExecContext(ctx, `UPDATE path_rules SET path=?,mode=?,maximum=?,seconds=?,ban=?,allow_ips=?
				WHERE site_id=? AND id=?`, append(args, site, id)...))
		}
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM path_rules WHERE site_id=?", site).Scan(&count); err != nil {
			return err
		}
		if count >= 32 {
			return errors.New("每个站点最多配置 32 条路径规则")
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO path_rules(path,mode,maximum,seconds,ban,allow_ips,site_id)
			VALUES (?,?,?,?,?,?,?)`, append(args, site)...)
		if err != nil && strings.Contains(err.Error(), "UNIQUE constraint") {
			return errors.New("这个站点已有同前缀的规则")
		}
		return err
	})
	if err != nil {
		p.renderProtection(w, r, http.StatusBadRequest, rule, err.Error())
		return
	}
	http.Redirect(w, r, "/protection?saved=1&site="+strconv.FormatInt(site, 10), http.StatusSeeOther)
}

func (p *panel) removePathRule(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	site, _ := strconv.ParseInt(r.PostForm.Get("site"), 10, 64)
	err := p.change(func(ctx context.Context, tx *sql.Tx) error {
		return requireSite(tx.ExecContext(ctx, "DELETE FROM path_rules WHERE id=? AND site_id=?", id, site))
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/protection?saved=1&site="+strconv.FormatInt(site, 10), http.StatusSeeOther)
}

func (p *panel) trafficPage(w http.ResponseWriter, r *http.Request) {
	view, ok := p.operationsView(w, r, "traffic")
	if !ok {
		return
	}
	var err error
	view.Budgets, view.Cycle, err = readBudgets(r.Context(), p.db, time.Now())
	if err != nil {
		http.Error(w, "无法读取流量统计", http.StatusInternalServerError)
		return
	}
	view.Network, _, _, _, _ = networkCounters()
	for _, site := range view.Sites {
		if _, ok := view.Budgets[site.ID]; !ok {
			view.Budgets[site.ID] = defaultBudget(site.ID)
		}
	}
	if view.Site > 0 {
		found := false
		for _, s := range view.Sites {
			found = found || s.ID == view.Site
		}
		if !found {
			http.NotFound(w, r)
			return
		}
	}
	view.Budget = view.Budgets[view.Site]
	if r.URL.Query().Get("saved") == "1" {
		view.Notice = "预算已保存。"
	}
	p.render(w, r, http.StatusOK, page{Ops: view})
}

func (p *panel) saveTrafficBudget(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm.Get
	id, idErr := strconv.ParseInt(form("site"), 10, 64)
	quota, err := budgetBytes(form("quota"))
	if err != nil || idErr != nil || id < 0 {
		http.Error(w, "请检查站点和预算额度", http.StatusBadRequest)
		return
	}
	b := trafficBudget{Site: id, Quota: quota, Day: 1, Mode: "alert"}
	if id == 0 {
		b.Day, _ = strconv.Atoi(form("bill_day"))
		b.Prior, err = budgetBytes(form("prior"))
		if err != nil || b.Day < 1 || b.Day > 28 {
			http.Error(w, "账单起始日应为 1 到 28，补录流量应为非负 GB", http.StatusBadRequest)
			return
		}
		b.PriorCycle = budgetCycle(time.Now(), b.Day)
	} else {
		var exists int
		if err := p.db.QueryRowContext(r.Context(), "SELECT count(*) FROM sites WHERE id=?", id).Scan(&exists); err != nil || exists == 0 {
			http.NotFound(w, r)
			return
		}
		b.Mode = form("mode")
		switch b.Mode {
		case "throttle", "block":
			b.Path, err = policyPath(form("path"))
			if b.Mode == "throttle" {
				b.Rate, _ = strconv.Atoi(form("rate"))
			}
			if err != nil || (b.Mode == "throttle" && (b.Rate < 1 || b.Rate > 102400)) {
				http.Error(w, "请检查降级路径和限速值", http.StatusBadRequest)
				return
			}
		case "alert":
		default:
			http.Error(w, "未知的降级动作", http.StatusBadRequest)
			return
		}
	}
	_, err = p.db.ExecContext(r.Context(), `INSERT INTO traffic_budgets(site_id,quota,bill_day,mode,path,rate,prior,prior_cycle)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(site_id) DO UPDATE SET quota=excluded.quota,bill_day=excluded.bill_day,
		mode=excluded.mode,path=excluded.path,rate=excluded.rate,prior=excluded.prior,prior_cycle=excluded.prior_cycle`,
		id, b.Quota, b.Day, b.Mode, b.Path, b.Rate, b.Prior, b.PriorCycle)
	if err != nil {
		http.Error(w, "保存预算失败", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/traffic?saved=1&site="+strconv.FormatInt(id, 10), http.StatusSeeOther)
}
