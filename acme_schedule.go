package main

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	_ "time/tzdata"
)

type renewalSettings struct {
	TimeZone, Clock string
	LeadDays        int
}

func (s renewalSettings) location() (*time.Location, error) {
	if s.TimeZone == "" {
		return time.Local, nil
	}
	return time.LoadLocation(s.TimeZone)
}

func readRenewalSettings(ctx context.Context, db queryRower) (renewalSettings, error) {
	var s renewalSettings
	err := db.QueryRowContext(ctx, "SELECT time_zone,lead_days,renew_clock FROM acme_settings WHERE id=1").
		Scan(&s.TimeZone, &s.LeadDays, &s.Clock)
	if errors.Is(err, sql.ErrNoRows) {
		return s, nil
	}
	return s, err
}

func renewalDate(leaf *x509.Certificate, now time.Time, settings renewalSettings) time.Time {
	minimum := now.Add(time.Minute)
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	lead := min(30*24*time.Hour, lifetime/3)
	if settings.LeadDays > 0 {
		lead = min(time.Duration(settings.LeadDays)*24*time.Hour, lifetime/2)
	}
	at := leaf.NotAfter.Add(-lead)
	if clock, err := time.Parse("15:04", settings.Clock); err == nil {
		location, err := settings.location()
		if err == nil {
			local := at.In(location)
			window := time.Date(local.Year(), local.Month(), local.Day(), clock.Hour(), clock.Minute(), 0, 0, location)
			if window.After(at) || window.Hour() != clock.Hour() || window.Minute() != clock.Minute() {
				window = time.Date(local.Year(), local.Month(), local.Day()-1, clock.Hour(), clock.Minute(), 0, 0, location)
			}
			at = maxTime(window, leaf.NotBefore.Add(time.Minute))
		}
	}
	return maxTime(at, minimum)
}

func (a *acmeManager) saveRenewalSettings(ctx context.Context, settings renewalSettings) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO acme_settings(id,time_zone,lead_days,renew_clock) VALUES(1,?,?,?)
		ON CONFLICT(id) DO UPDATE SET time_zone=excluded.time_zone,lead_days=excluded.lead_days,renew_clock=excluded.renew_clock`,
		settings.TimeZone, settings.LeadDays, settings.Clock); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.generation FROM certificates c
		JOIN acme_orders a ON a.id=c.id WHERE a.state='ready'`)
	if err != nil {
		return err
	}
	type issued struct{ id, generation string }
	var certificates []issued
	for rows.Next() {
		var c issued
		if err := rows.Scan(&c.id, &c.generation); err != nil {
			_ = rows.Close()
			return err
		}
		certificates = append(certificates, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	now := time.Now()
	for _, c := range certificates {
		chain, err := os.ReadFile(filepath.Join(certificateDirectory(a.root, c.id, c.generation), "fullchain.pem"))
		if err != nil {
			return fmt.Errorf("无法读取已签发证书 %s 的有效期: %w", c.id, err)
		}
		block, _ := pem.Decode(chain)
		if block == nil {
			return fmt.Errorf("无法解析证书 %s 的有效期", c.id)
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		at := renewalDate(leaf, now, settings)
		if _, err := tx.ExecContext(ctx, "UPDATE acme_orders SET next_attempt=? WHERE id=?", at.Unix(), c.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func formatPanelTime(value time.Time, location *time.Location, layout string) string {
	return value.In(location).Format(layout)
}

func formatPanelUnix(value int64, location *time.Location, layout string) string {
	return formatPanelTime(time.Unix(value, 0), location, layout)
}
