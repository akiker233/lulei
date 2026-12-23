package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

func listACMEOrders(ctx context.Context, db *sql.DB) ([]acmeOrder, error) {
	rows, err := db.QueryContext(ctx, `SELECT a.id,a.name,a.domains,a.email,a.method,a.directory,a.state,a.last_error,
		a.next_attempt,a.last_attempt,a.failures,COALESCE(c.expires_at,0),COALESCE(m.records,'')
		FROM acme_orders a LEFT JOIN certificates c ON c.id=a.id
		LEFT JOIN acme_manual_orders m ON m.id=a.id ORDER BY a.name,a.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var orders []acmeOrder
	for rows.Next() {
		var order acmeOrder
		var records string
		if err := rows.Scan(&order.ID, &order.Name, &order.Domains, &order.Email, &order.Method, &order.Directory,
			&order.State, &order.LastError, &order.Next, &order.Last, &order.Failures, &order.Expires, &records); err != nil {
			return nil, err
		}
		if records != "" {
			if err := json.Unmarshal([]byte(records), &order.Records); err != nil {
				return nil, err
			}
		}
		orders = append(orders, order)
	}
	return orders, rows.Err()
}

func (p *panel) confirmACMEDNS(w http.ResponseWriter, r *http.Request) {
	if p.acme == nil {
		http.Error(w, "ACME 服务未就绪", http.StatusServiceUnavailable)
		return
	}
	id := r.PostForm.Get("id")
	if !certificateIDPattern.MatchString(id) {
		http.Error(w, "任务编号无效", http.StatusBadRequest)
		return
	}
	result, err := p.db.ExecContext(r.Context(), `UPDATE acme_orders SET state='queued',next_attempt=?
		WHERE id=? AND method='manual' AND state='dns_pending'`, time.Now().Unix(), id)
	if err != nil {
		http.Error(w, "无法提交 DNS 验证", http.StatusInternalServerError)
		return
	}
	if count, _ := result.RowsAffected(); count != 1 {
		http.Error(w, "任务当前未等待手动验证", http.StatusConflict)
		return
	}
	p.acme.notify()
	http.Redirect(w, r, "/certificates?result=dns-queued", http.StatusSeeOther)
}

func (p *panel) addACME(w http.ResponseWriter, r *http.Request) {
	if p.acme == nil {
		http.Error(w, "ACME 服务未就绪", http.StatusServiceUnavailable)
		return
	}
	form := r.PostForm.Get
	order := acmeOrder{Name: form("name"), Domains: form("domains"), Email: form("email"), Method: form("method")}
	data := page{CertPage: true, ShowACME: true, ACMEForm: order}
	if form("tos") != "on" {
		data.Problem = "请确认已阅读并同意 CA 的服务条款。"
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	if err := p.acme.queue(r.Context(), order, form("token")); err != nil {
		data.Problem = err.Error()
		p.render(w, r, http.StatusBadRequest, data)
		return
	}
	http.Redirect(w, r, "/certificates?result=queued", http.StatusSeeOther)
}

func (p *panel) retryACME(w http.ResponseWriter, r *http.Request) {
	if p.acme == nil {
		http.Error(w, "ACME 服务未就绪", http.StatusServiceUnavailable)
		return
	}
	id := r.PostForm.Get("id")
	if !certificateIDPattern.MatchString(id) {
		http.Error(w, "任务编号无效", http.StatusBadRequest)
		return
	}
	var method string
	var last int64
	if err := p.db.QueryRowContext(r.Context(), `SELECT method,last_attempt FROM acme_orders
		WHERE id=? AND state='failed'`, id).Scan(&method, &last); err != nil {
		http.Error(w, "只能重试失败的证书任务", http.StatusConflict)
		return
	}
	if time.Since(time.Unix(last, 0)) < time.Minute {
		http.Error(w, "请在上次尝试一分钟后重试", http.StatusTooManyRequests)
		return
	}
	token := strings.TrimSpace(r.PostForm.Get("token"))
	if method == "cloudflare" && token != "" {
		if err := p.acme.writeToken(id, token); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	result, err := p.db.ExecContext(r.Context(), `UPDATE acme_orders SET state='queued',next_attempt=?
		WHERE id=? AND state='failed'`, time.Now().Unix(), id)
	if err != nil {
		http.Error(w, "无法更新签发任务", http.StatusInternalServerError)
		return
	}
	if count, _ := result.RowsAffected(); count != 1 {
		http.Error(w, "签发任务正在处理", http.StatusConflict)
		return
	}
	p.acme.notify()
	http.Redirect(w, r, "/certificates?result=retried", http.StatusSeeOther)
}
