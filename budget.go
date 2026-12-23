package main

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
)

const gb = 1000000000

type trafficBudget struct {
	Site, Quota, Used, Prior int64
	Day, Rate                int
	Mode, Path, State        string
	PriorCycle               string
	Action                   string
}

func (b trafficBudget) UsedGB() float64  { return float64(b.Used) / gb }
func (b trafficBudget) QuotaGB() float64 { return float64(b.Quota) / gb }
func (b trafficBudget) PriorGB() float64 { return float64(b.Prior) / gb }

type budgetDirective struct {
	Mode string `json:"mode"`
	Path string `json:"path"`
	Rate int    `json:"rate"`
}

func defaultBudget(site int64) trafficBudget {
	b := trafficBudget{Site: site, Day: 1, Mode: "alert", State: "未设额度"}
	if site == 0 {
		b.Quota = 500 * gb
		b.State = "正常"
	}
	return b
}

func budgetCycle(now time.Time, day int) string {
	start := time.Date(now.Year(), now.Month(), day, 0, 0, 0, 0, now.Location())
	if now.Before(start) {
		start = start.AddDate(0, -1, 0)
	}
	return start.Format(time.DateOnly)
}

func readBudgets(ctx context.Context, db *sql.DB, now time.Time) (map[int64]trafficBudget, string, error) {
	budgets := map[int64]trafficBudget{0: defaultBudget(0)}
	rows, err := db.QueryContext(ctx, `SELECT site_id,quota,bill_day,mode,path,rate,prior,prior_cycle FROM traffic_budgets`)
	if err != nil {
		return nil, "", err
	}
	for rows.Next() {
		var b trafficBudget
		if err := rows.Scan(&b.Site, &b.Quota, &b.Day, &b.Mode, &b.Path, &b.Rate, &b.Prior, &b.PriorCycle); err != nil {
			_ = rows.Close()
			return nil, "", err
		}
		budgets[b.Site] = b
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return nil, "", err
	}
	cycle := budgetCycle(now, budgets[0].Day)
	rows, err = db.QueryContext(ctx, "SELECT site_id,sum(bytes) FROM traffic_daily WHERE day>=? AND day<=? GROUP BY site_id", cycle, now.Format(time.DateOnly))
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var id, used int64
		if err := rows.Scan(&id, &used); err != nil {
			return nil, "", err
		}
		b, ok := budgets[id]
		if !ok {
			b = defaultBudget(id)
		}
		b.Used = used
		budgets[id] = b
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	for id, b := range budgets {
		if b.PriorCycle == cycle {
			b.Used += b.Prior
		} else {
			b.Prior = 0
		}
		b.State = "未设额度"
		if b.Quota != 0 {
			switch {
			case b.Used >= b.Quota*85/100:
				b.State = "已达降级阈值"
			case b.Used >= b.Quota*70/100:
				b.State = "告警"
			default:
				b.State = "正常"
			}
		}
		budgets[id] = b
	}
	for id := range budgetDirectives(budgets) {
		site, _ := strconv.ParseInt(id, 10, 64)
		b := budgets[site]
		b.Action = b.Mode
		budgets[site] = b
	}
	return budgets, cycle, nil
}

func budgetDirectives(budgets map[int64]trafficBudget) map[string]budgetDirective {
	active := make(map[string]budgetDirective)
	for id, b := range budgets {
		if id == 0 || b.Path == "" || b.Mode == "alert" {
			continue
		}
		if b.State == "已达降级阈值" || budgets[0].State == "已达降级阈值" {
			active[strconv.FormatInt(id, 10)] = budgetDirective{Mode: b.Mode, Path: b.Path, Rate: b.Rate}
		}
	}
	return active
}

func budgetBytes(value string) (int64, error) {
	if strings.TrimSpace(value) == "" {
		return 0, nil
	}
	gbValue, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || math.IsNaN(gbValue) || gbValue < 0 || gbValue > 1000000 {
		return 0, errors.New("流量请输入 0 到 1000000 GB")
	}
	return int64(math.Round(gbValue * gb)), nil
}
