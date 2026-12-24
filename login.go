package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"log"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const (
	panelSessionTTL = 12 * time.Hour
	loginWindow     = 2 * time.Minute
	loginLimit      = 10
)

var adminUsernamePattern = regexp.MustCompile("^[A-Za-z0-9._@-]{1,64}$")

func validAdminUsername(name string) bool { return adminUsernamePattern.MatchString(name) }

type loginFailures struct {
	count int
	until time.Time
}

func sessionCookie(r *http.Request) http.Cookie {
	c := http.Cookie{Name: "lulei-session", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if r.TLS != nil {
		c.Name = "__Host-lulei-session"
		c.Secure = true
	}
	return c
}

func panelToken(r *http.Request) (id [sha256.Size]byte, ok bool) {
	c, err := r.Cookie(sessionCookie(r).Name)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return id, false
	}
	return sha256.Sum256([]byte(c.Value)), true
}

func (p *panel) loggedIn(r *http.Request) bool {
	id, ok := panelToken(r)
	if !ok {
		return false
	}
	p.authMu.Lock()
	defer p.authMu.Unlock()
	if expiry, exists := p.sessions[id]; exists && time.Now().Before(expiry) {
		return true
	}
	delete(p.sessions, id)
	return false
}

func panelDestination(next string) string {
	switch next {
	case "certificates", "settings":
		return "/" + next
	case "alerts":
		return alertSettingsPath
	}
	return "/"
}

type loginForm struct {
	Username string
	Next     string
	Problem  string
}

func renderLogin(w http.ResponseWriter, status int, data loginForm) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pageTemplate.ExecuteTemplate(w, "login.html", data); err != nil {
		log.Print(err)
	}
}

func (p *panel) loginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if p.loggedIn(r) {
		http.Redirect(w, r, panelDestination(next), http.StatusSeeOther)
		return
	}
	renderLogin(w, http.StatusOK, loginForm{Next: next})
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "登录表单无效", http.StatusBadRequest)
		return
	}
	data := loginForm{Username: r.PostForm.Get("username"), Next: r.PostForm.Get("next")}
	password := sha256.Sum256([]byte(r.PostForm.Get("password")))
	valid := subtle.ConstantTimeCompare(p.secret[:], password[:]) == 1 && data.Username == p.username
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	old, _ := panelToken(r)
	token, status := p.startSession(ip, old, valid, time.Now())
	switch status {
	case http.StatusUnauthorized:
		data.Problem = "用户名或密码有误。"
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", strconv.Itoa(int(loginWindow.Seconds())))
		data.Problem = "尝试次数过多，请稍后再试。"
	case http.StatusServiceUnavailable:
		data.Problem = "当前登录会话过多，请稍后再试。"
	default:
		cookie := sessionCookie(r)
		cookie.Value = token
		cookie.MaxAge = int(panelSessionTTL.Seconds())
		http.SetCookie(w, &cookie)
		http.Redirect(w, r, panelDestination(data.Next), http.StatusSeeOther)
		return
	}
	renderLogin(w, status, data)
}

func (p *panel) startSession(ip string, old [sha256.Size]byte, valid bool, now time.Time) (string, int) {
	p.authMu.Lock()
	defer p.authMu.Unlock()
	failed := p.failures[ip]
	if !now.Before(failed.until) {
		failed = loginFailures{until: now.Add(loginWindow)}
	}
	if failed.count >= loginLimit {
		return "", http.StatusTooManyRequests
	}
	if !valid {
		if len(p.failures) >= 4096 && failed.count == 0 {
			for address, entry := range p.failures {
				if !now.Before(entry.until) {
					delete(p.failures, address)
				}
			}
		}
		if len(p.failures) < 4096 || failed.count > 0 {
			failed.count++
			p.failures[ip] = failed
		}
		return "", http.StatusUnauthorized
	}
	delete(p.failures, ip)
	delete(p.sessions, old)
	for key, expires := range p.sessions {
		if !now.Before(expires) {
			delete(p.sessions, key)
		}
	}
	if len(p.sessions) >= 128 {
		return "", http.StatusServiceUnavailable
	}
	token := rand.Text()
	p.sessions[sha256.Sum256([]byte(token))] = now.Add(panelSessionTTL)
	return token, http.StatusSeeOther
}

func (p *panel) logout(w http.ResponseWriter, r *http.Request) {
	if id, ok := panelToken(r); ok {
		p.authMu.Lock()
		delete(p.sessions, id)
		p.authMu.Unlock()
	}
	cookie := sessionCookie(r)
	cookie.MaxAge = -1
	http.SetCookie(w, &cookie)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
