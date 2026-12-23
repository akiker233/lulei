package main

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type certificateEdit struct {
	ID, Name, Method, Generation, State string
	Issued                              bool
	Used                                int
	PanelUse                            bool
	Chain, Key                          string
	PEMError                            bool
}

func lookupCertificate(ctx context.Context, db *sql.Tx, id string) (certificateEdit, error) {
	var c certificateEdit
	c.ID = id
	if !certificateIDPattern.MatchString(id) {
		return c, sql.ErrNoRows
	}
	err := db.QueryRowContext(ctx, `SELECT COALESCE(c.name,a.name),COALESCE(a.method,''),COALESCE(c.generation,''),
		COALESCE(a.state,''),c.id IS NOT NULL,(SELECT count(*) FROM sites WHERE certificate_id=x.id)
		FROM (SELECT id FROM certificates WHERE id=? UNION SELECT id FROM acme_orders WHERE id=?) x
		LEFT JOIN certificates c ON c.id=x.id LEFT JOIN acme_orders a ON a.id=x.id`,
		id, id).Scan(&c.Name, &c.Method, &c.Generation, &c.State, &c.Issued, &c.Used)
	return c, err
}

func (p *panel) certificateEditor(w http.ResponseWriter, r *http.Request, id, name, problem string, status int) {
	c, err := func() (certificateEdit, error) {
		p.mutate.Lock()
		defer p.mutate.Unlock()
		tx, err := p.db.BeginTx(r.Context(), nil)
		if err != nil {
			return certificateEdit{}, err
		}
		defer tx.Rollback()
		c, err := lookupCertificate(r.Context(), tx, id)
		if err != nil {
			return c, err
		}
		hosts, err := p.panelCertificateHosts(r.Context(), tx, id)
		c.PanelUse = len(hosts) != 0
		if err == nil && c.Issued && p.edge != nil {
			c.Chain, c.Key, c.PEMError = c.readPEM(p.edge.Root)
		}
		return c, err
	}()
	if err != nil {
		certificateRequestError(w, err)
		return
	}
	if problem != "" {
		c.Name = name
	}
	p.render(w, r, status, page{CertPage: true, CertEdit: &c, Problem: problem})
}

func (c certificateEdit) readPEM(root string) (chain, key string, failed bool) {
	dir := certificateDirectory(root, c.ID, c.Generation)
	chainFile, chainErr := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	keyFile, keyErr := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	return string(chainFile), string(keyFile), chainErr != nil || keyErr != nil
}

func normalizedPEM(value string) string {
	return strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
}

func certificateRequestError(w http.ResponseWriter, err error) {
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "找不到证书", http.StatusNotFound)
		return
	}
	http.Error(w, "无法读取证书", http.StatusInternalServerError)
}

func (p *panel) updateCertificate(w http.ResponseWriter, r *http.Request) {
	form := r.PostForm.Get
	id, name := form("id"), strings.TrimSpace(form("name"))
	invalid := func(problem string) { p.certificateEditor(w, r, id, name, problem, http.StatusBadRequest) }
	if name == "" || len([]rune(name)) > 80 {
		invalid("证书名称应为 1–80 个字符。")
		return
	}
	chain, key := normalizedPEM(form("chain")), normalizedPEM(form("key"))
	replace := chain != "" || key != ""
	var staged, previous string
	err := p.change(func(ctx context.Context, tx *sql.Tx) error {
		c, err := lookupCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.State == "running" {
			return errors.New("证书正在签发，请稍后再编辑。")
		}
		if c.Method != "" {
			if replace {
				return errors.New("此证书由 ACME 管理。更换域名或验证方式时，请新建证书，再给站点切换证书。")
			}
			if _, err := tx.ExecContext(ctx, "UPDATE acme_orders SET name=? WHERE id=?", name, id); err != nil {
				return err
			}
		}
		if replace {
			if r.PostForm.Has("pem_generation") && form("pem_generation") != c.Generation {
				return errors.New("证书已更新。请重新打开编辑页面后再试。")
			}
			activeChain, activeKey, failed := c.readPEM(p.edge.Root)
			replace = failed || chain != normalizedPEM(activeChain) || key != normalizedPEM(activeKey)
		}
		if !replace {
			_, err := tx.ExecContext(ctx, "UPDATE certificates SET name=? WHERE id=?", name, id)
			return err
		}
		material, err := parseCertificateMaterial([]byte(chain), []byte(key))
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT domain,aliases FROM sites WHERE certificate_id=?", id)
		if err != nil {
			return err
		}
		for rows.Next() {
			var site Site
			if err := rows.Scan(&site.Domain, &site.Aliases); err != nil {
				_ = rows.Close()
				return err
			}
			for _, domain := range site.domains() {
				if !certificateCovers(material.Leaf, domain) {
					_ = rows.Close()
					return fmt.Errorf("新证书未覆盖已关联站点域名 %s。", domain)
				}
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		hosts, err := p.panelCertificateHosts(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, host := range hosts {
			if material.Leaf.VerifyHostname(host) != nil {
				return fmt.Errorf("新证书未覆盖面板访问地址 %s。", host)
			}
		}
		generation := newCertificateID()
		target := certificateDirectory(p.edge.Root, id, generation)
		if err := writeCertificate(target, material); err != nil {
			return err
		}
		staged, previous = target, certificateDirectory(p.edge.Root, id, c.Generation)
		_, err = tx.ExecContext(ctx, "UPDATE certificates SET name=?,domains=?,expires_at=?,generation=? WHERE id=?",
			name, certificateNames(material.Leaf), material.Leaf.NotAfter.Unix(), generation, id)
		return err
	})
	if err != nil {
		if staged != "" {
			removeCertificateFiles(staged)
		}
		invalid(err.Error())
		return
	}
	if previous != "" {
		removeCertificateFiles(previous)
	}
	http.Redirect(w, r, "/certificates?result=updated", http.StatusSeeOther)
}

func (p *panel) exportCertificate(w http.ResponseWriter, r *http.Request) {
	id, format := r.PostForm.Get("id"), r.PostForm.Get("format")
	if format != "chain" && format != "bundle" || p.edge == nil {
		http.Error(w, "无效的导出方式", http.StatusBadRequest)
		return
	}
	p.mutate.Lock()
	defer p.mutate.Unlock()
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		certificateRequestError(w, err)
		return
	}
	c, err := lookupCertificate(r.Context(), tx, id)
	if err == nil {
		var hosts []string
		hosts, err = p.panelCertificateHosts(r.Context(), tx, id)
		c.PanelUse = len(hosts) != 0
	}
	_ = tx.Rollback()
	if err != nil || !c.Issued {
		if err == nil {
			err = sql.ErrNoRows
		}
		certificateRequestError(w, err)
		return
	}
	dir := certificateDirectory(p.edge.Root, id, c.Generation)
	chain, err := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if err != nil {
		certificateRequestError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if format == "chain" {
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", "attachment; filename=fullchain.pem")
		_, _ = w.Write(chain)
		return
	}
	key, err := os.ReadFile(filepath.Join(dir, "privkey.pem"))
	if err != nil {
		certificateRequestError(w, err)
		return
	}
	var result bytes.Buffer
	archive := zip.NewWriter(&result)
	for _, file := range []struct {
		name string
		data []byte
	}{{"fullchain.pem", chain}, {"privkey.pem", key}} {
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(0600)
		entry, err := archive.CreateHeader(header)
		if err == nil {
			_, err = entry.Write(file.data)
		}
		if err != nil {
			certificateRequestError(w, err)
			return
		}
	}
	if err := archive.Close(); err != nil {
		certificateRequestError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=lulei-certificate.zip")
	_, _ = result.WriteTo(w)
}

func (p *panel) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	id := r.PostForm.Get("id")
	if r.PostForm.Get("confirm") != "on" {
		http.Error(w, "请确认删除证书", http.StatusBadRequest)
		return
	}
	var managed bool
	err := p.change(func(ctx context.Context, tx *sql.Tx) error {
		c, err := lookupCertificate(ctx, tx, id)
		if err != nil {
			return err
		}
		if c.Used != 0 {
			return errors.New("证书仍关联站点，请先在这些站点切换证书。")
		}
		if c.State == "running" {
			return errors.New("证书正在签发，请稍后再删除。")
		}
		hosts, err := p.panelCertificateHosts(ctx, tx, id)
		if err != nil {
			return err
		}
		if len(hosts) != 0 {
			return errors.New("管理面板正在使用此证书或已选择它，请先更换面板证书并重启服务。")
		}
		managed = c.Method != ""
		for _, table := range []string{"acme_manual_orders", "acme_orders", "certificates"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE id=?", id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			certificateRequestError(w, err)
		} else {
			http.Error(w, err.Error(), http.StatusConflict)
		}
		return
	}
	cleanup := os.RemoveAll(certificateDirectory(p.edge.Root, id, ""))
	if managed {
		for _, part := range []string{"tokens", "pending-keys"} {
			if err := os.Remove(filepath.Join(p.edge.Root, "acme-private", part, id)); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanup = errors.Join(cleanup, err)
			}
		}
	}
	result := "removed"
	if cleanup != nil {
		result = "remove-cleanup"
	}
	http.Redirect(w, r, "/certificates?result="+result, http.StatusSeeOther)
}
