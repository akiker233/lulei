package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const mb = 1_000_000

type trafficLimit struct {
	ID     int64  `json:"id"`
	Site   int64  `json:"-"`
	Path   string `json:"path"`
	PerIP  int64  `json:"per_ip"`
	Shared int64  `json:"shared"`
	Window int    `json:"window"`
}

func (l trafficLimit) PerIPMB() int64  { return l.PerIP / mb }
func (l trafficLimit) SharedMB() int64 { return l.Shared / mb }
func (l trafficLimit) Minutes() int    { return l.Window / 60 }

func listTrafficLimits(ctx context.Context, db siteReader) (map[int64][]trafficLimit, error) {
	rows, err := db.QueryContext(ctx, "SELECT id,site_id,path,per_ip,shared,seconds FROM traffic_limits ORDER BY length(path) DESC,path")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bySite := make(map[int64][]trafficLimit)
	for rows.Next() {
		var l trafficLimit
		if err := rows.Scan(&l.ID, &l.Site, &l.Path, &l.PerIP, &l.Shared, &l.Window); err != nil {
			return nil, err
		}
		bySite[l.Site] = append(bySite[l.Site], l)
	}
	return bySite, rows.Err()
}

func (p *panel) trafficLimitsPage(w http.ResponseWriter, r *http.Request) {
	p.renderTrafficLimits(w, r, http.StatusOK, trafficLimit{}, "")
}

func (p *panel) renderTrafficLimits(w http.ResponseWriter, r *http.Request, status int, input trafficLimit, problem string) {
	view, ok := p.operationsView(w, r, "limits")
	if !ok {
		return
	}
	site := view.Site
	if input.Site > 0 {
		site = input.Site
	}
	view.Site = 0
	if site == 0 && len(view.Sites) != 0 {
		site = view.Sites[0].ID
	}
	for _, s := range view.Sites {
		if s.ID == site {
			view.Site, view.Limits = s.ID, s.TrafficLimits
			break
		}
	}
	view.Limit = trafficLimit{Site: view.Site, PerIP: 100 * mb, Window: 3600}
	edit, _ := strconv.ParseInt(r.URL.Query().Get("edit"), 10, 64)
	for _, l := range view.Limits {
		if l.ID == edit {
			view.Limit = l
			break
		}
	}
	if problem != "" {
		view.Limit, view.Problem = input, problem
	}
	if r.URL.Query().Get("saved") == "1" {
		view.Notice = "流量规则已更新。"
	}
	p.render(w, r, status, page{Ops: view})
}

func (p *panel) saveTrafficLimit(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm.Get
	site, siteErr := strconv.ParseInt(form("site"), 10, 64)
	id, idErr := strconv.ParseInt(form("id"), 10, 64)
	perIP, ipErr := strconv.ParseInt(form("per_ip"), 10, 32)
	shared, sharedErr := strconv.ParseInt(form("shared"), 10, 32)
	minutes, minutesErr := strconv.ParseInt(form("minutes"), 10, 32)
	l := trafficLimit{ID: id, Site: site, Path: form("path"), PerIP: perIP * mb, Shared: shared * mb, Window: int(minutes) * 60}
	prefix, err := policyPath(l.Path)
	if err != nil {
		p.renderTrafficLimits(w, r, http.StatusBadRequest, l, err.Error())
		return
	}
	l.Path = prefix
	if errors.Join(siteErr, idErr, ipErr, sharedErr, minutesErr) != nil || site < 1 || id < 0 ||
		perIP < 0 || perIP > 1_000_000 || shared < 0 || shared > 1_000_000 || perIP+shared == 0 ||
		minutes < 1 || minutes > 1440 {
		p.renderTrafficLimits(w, r, http.StatusBadRequest, l, "请至少设置一个有效的流量上限，并填写 1 到 1440 分钟的窗口。")
		return
	}
	err = p.change(func(ctx context.Context, tx *sql.Tx) error {
		args := []any{l.Path, l.PerIP, l.Shared, l.Window, site}
		if id != 0 {
			return requireSite(tx.ExecContext(ctx, "UPDATE traffic_limits SET path=?,per_ip=?,shared=?,seconds=? WHERE site_id=? AND id=?", append(args, id)...))
		}
		var exists bool
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sites WHERE id=?),(SELECT count(*) FROM traffic_limits WHERE site_id=?)", site, site).Scan(&exists, &count); err != nil {
			return err
		}
		if !exists || count >= 32 {
			return errors.New("找不到站点，或已达到每站点 32 条规则的上限")
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO traffic_limits(path,per_ip,shared,seconds,site_id) VALUES (?,?,?,?,?)", args...)
		return err
	})
	if err != nil {
		problem := "无法保存流量规则，请检查站点与路径配置。"
		if strings.Contains(err.Error(), "UNIQUE constraint") {
			problem = "这个站点已有相同路径前缀的流量规则。"
		}
		p.renderTrafficLimits(w, r, http.StatusBadRequest, l, problem)
		return
	}
	http.Redirect(w, r, "/traffic/limits?saved=1&site="+strconv.FormatInt(site, 10), http.StatusSeeOther)
}

func (p *panel) deleteTrafficLimit(w http.ResponseWriter, r *http.Request) {
	site, siteErr := strconv.ParseInt(r.PostForm.Get("site"), 10, 64)
	id, idErr := strconv.ParseInt(r.PostForm.Get("id"), 10, 64)
	if siteErr != nil || idErr != nil || site < 1 || id < 1 {
		http.Error(w, "流量规则编号无效", http.StatusBadRequest)
		return
	}
	if err := p.change(func(ctx context.Context, tx *sql.Tx) error {
		return requireSite(tx.ExecContext(ctx, "DELETE FROM traffic_limits WHERE site_id=? AND id=?", site, id))
	}); err != nil {
		http.Error(w, "无法删除流量规则", http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/traffic/limits?saved=1&site="+strconv.FormatInt(site, 10), http.StatusSeeOther)
}
