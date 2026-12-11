// Package webapp implements the HTTP server, security middleware, and all CRM & Mini App routes.
package webapp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookieName = "vpn_session"
	SessionTTLSeconds = 7 * 86400

	authMaxFailures = 5
	authWindowSec   = 60
	authLockoutSec  = 120
	apiMaxRequests  = 180
	apiWindowSec    = 60
)

type AdminPrincipal struct {
	ID        int64  `json:"id"`
	AuthType  string `json:"auth_type"`
	FirstName string `json:"first_name"`
}

type ClientPrincipal struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Username  string `json:"username"`
}

type RateLimiter struct {
	mu           sync.Mutex
	authFailures map[string][]float64
	authBlocked  map[string]float64
	apiRequests  map[string][]float64
	lastPrune    float64
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		authFailures: make(map[string][]float64),
		authBlocked:  make(map[string]float64),
		apiRequests:  make(map[string][]float64),
		lastPrune:    float64(time.Now().UnixNano()) / 1e9,
	}
}

// pruneLocked removes expired IP entries at most once every 5 minutes to bound memory under long uptime.
func (rl *RateLimiter) pruneLocked(now float64) {
	if now-rl.lastPrune < 300 {
		return
	}
	rl.lastPrune = now
	for ip, until := range rl.authBlocked {
		if now >= until {
			delete(rl.authBlocked, ip)
		}
	}
	for ip, q := range rl.authFailures {
		if len(q) == 0 || now-q[len(q)-1] > authWindowSec {
			delete(rl.authFailures, ip)
		}
	}
	for ip, q := range rl.apiRequests {
		if len(q) == 0 || now-q[len(q)-1] > apiWindowSec {
			delete(rl.apiRequests, ip)
		}
	}
}

func (rl *RateLimiter) Reset() {
	rl.mu.Lock()
	rl.authFailures = make(map[string][]float64)
	rl.authBlocked = make(map[string]float64)
	rl.apiRequests = make(map[string][]float64)
	rl.mu.Unlock()
}

func (rl *RateLimiter) CheckAuthAllowed(ip string) (int, bool) {
	now := float64(time.Now().UnixNano()) / 1e9
	rl.mu.Lock()
	defer rl.mu.Unlock()
	until := rl.authBlocked[ip]
	if now < until {
		retry := int(until-now) + 1
		return retry, false
	}
	return 0, true
}

func (rl *RateLimiter) RecordAuthFailure(ip string) bool {
	now := float64(time.Now().UnixNano()) / 1e9
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.pruneLocked(now)
	q := rl.authFailures[ip]
	var kept []float64
	for _, ts := range q {
		if now-ts <= authWindowSec {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	if len(kept) >= authMaxFailures {
		rl.authBlocked[ip] = now + authLockoutSec
		delete(rl.authFailures, ip)
		return true
	}
	rl.authFailures[ip] = kept
	return false
}

func (rl *RateLimiter) ClearAuthFailures(ip string) {
	rl.mu.Lock()
	delete(rl.authFailures, ip)
	delete(rl.authBlocked, ip)
	rl.mu.Unlock()
}

func (rl *RateLimiter) CheckAPIRateLimit(ip string) bool {
	now := float64(time.Now().UnixNano()) / 1e9
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.pruneLocked(now)
	q := rl.apiRequests[ip]
	var kept []float64
	for _, ts := range q {
		if now-ts <= apiWindowSec {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= apiMaxRequests {
		rl.apiRequests[ip] = kept
		return false
	}
	kept = append(kept, now)
	rl.apiRequests[ip] = kept
	return true
}

func GetClientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = h
	}
	if peer == "" {
		peer = "127.0.0.1"
	}
	if peer == "127.0.0.1" || peer == "::1" || peer == "localhost" || peer == "testclient" {
		for _, hdr := range []string{"CF-Connecting-IP", "X-Real-IP", "X-Forwarded-For"} {
			raw := strings.TrimSpace(r.Header.Get(hdr))
			if raw != "" {
				cand, _, _ := strings.Cut(raw, ",")
				cand = strings.TrimSpace(cand)
				if _, err := netip.ParseAddr(cand); err == nil {
					return cand
				}
			}
		}
	}
	return peer
}

func IsHTTPSRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) sessionSecret() []byte {
	sum := sha256.Sum256([]byte("vpn_session_v1:" + s.Cfg.AdminAPIKey + ":" + s.Cfg.Token))
	return sum[:]
}

func (s *Server) CreateSessionToken(adminID int64, ttlSec int64) string {
	nonceBytes := make([]byte, 8)
	_, _ = rand.Read(nonceBytes)
	payload := struct {
		Aid int64  `json:"aid"`
		Exp int64  `json:"exp"`
		N   string `json:"n"`
	}{
		Aid: adminID,
		Exp: time.Now().Unix() + ttlSec,
		N:   hex.EncodeToString(nonceBytes),
	}
	raw, _ := json.Marshal(payload)
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.sessionSecret())
	mac.Write([]byte(b64))
	sig := hex.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func (s *Server) VerifySessionToken(token string) *AdminPrincipal {
	dot := strings.IndexByte(token, '.')
	if token == "" || dot <= 0 {
		return nil
	}
	b64 := token[:dot]
	sig := token[dot+1:]
	mac := hmac.New(sha256.New, s.sessionSecret())
	mac.Write([]byte(b64))
	expected := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(b64, "="))
	if err != nil {
		return nil
	}
	var payload struct {
		Aid int64 `json:"aid"`
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return nil
	}
	if payload.Exp <= time.Now().Unix() || !s.Cfg.IsAdmin(payload.Aid) {
		return nil
	}
	return &AdminPrincipal{ID: payload.Aid, AuthType: "session", FirstName: "Web Admin"}
}

func (s *Server) verifyInitData(initData string) (*ClientPrincipal, error) {
	if initData == "" {
		return nil, errors.New("empty initData")
	}
	vals, err := url.ParseQuery(initData)
	if err != nil {
		return nil, err
	}
	checkHash := vals.Get("hash")
	if checkHash == "" {
		return nil, errors.New("no hash")
	}
	var pairs []string
	for k, list := range vals {
		if k == "hash" || len(list) == 0 {
			continue
		}
		pairs = append(pairs, k+"="+list[len(list)-1])
	}
	sort.Strings(pairs)
	dataCheck := strings.Join(pairs, "\n")

	secMac := hmac.New(sha256.New, []byte("WebAppData"))
	secMac.Write([]byte(s.Cfg.Token))
	secret := secMac.Sum(nil)

	calcMac := hmac.New(sha256.New, secret)
	calcMac.Write([]byte(dataCheck))
	calcHash := hex.EncodeToString(calcMac.Sum(nil))

	if subtle.ConstantTimeCompare([]byte(calcHash), []byte(checkHash)) != 1 {
		return nil, errors.New("invalid hash")
	}

	authDate, err := strconv.ParseInt(vals.Get("auth_date"), 10, 64)
	if err != nil || authDate <= 0 {
		return nil, errors.New("invalid auth_date")
	}
	now := time.Now().Unix()
	if now-authDate > 86400 || authDate-now > 60 {
		return nil, errors.New("expired")
	}

	userRaw := vals.Get("user")
	var rawMap map[string]any
	if err := json.Unmarshal([]byte(userRaw), &rawMap); err != nil || rawMap == nil {
		return nil, errors.New("invalid user json")
	}
	var uid int64
	switch idv := rawMap["id"].(type) {
	case float64:
		uid = int64(idv)
	case string:
		uid, err = strconv.ParseInt(idv, 10, 64)
		if err != nil {
			return nil, errors.New("invalid user id")
		}
	default:
		return nil, errors.New("missing user id")
	}
	if uid == 0 {
		return nil, errors.New("zero user id")
	}
	fn, _ := rawMap["first_name"].(string)
	ln, _ := rawMap["last_name"].(string)
	un, _ := rawMap["username"].(string)
	return &ClientPrincipal{
		ID:        uid,
		FirstName: fn,
		LastName:  ln,
		Username:  un,
	}, nil
}

func (s *Server) TryGetAuthenticatedAdmin(r *http.Request) *AdminPrincipal {
	initData := strings.TrimSpace(r.Header.Get("X-Telegram-Init-Data"))
	if initData != "" && initData != "dev_mode" {
		if u, err := s.verifyInitData(initData); err == nil && s.Cfg.IsAdmin(u.ID) {
			fn := u.FirstName
			if fn == "" {
				fn = "Admin"
			}
			return &AdminPrincipal{ID: u.ID, AuthType: "telegram", FirstName: fn}
		}
	}
	apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if apiKey != "" && s.Cfg.AdminAPIKey != "" && subtle.ConstantTimeCompare([]byte(apiKey), []byte(s.Cfg.AdminAPIKey)) == 1 {
		return &AdminPrincipal{ID: s.Cfg.AdminID, AuthType: "api_key", FirstName: "API Admin"}
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if aid, uname, _, ok := s.verifyTrackedSessionCookie(c.Value); ok {
			if uname == "" {
				uname = "Admin"
			}
			return &AdminPrincipal{ID: aid, AuthType: "session", FirstName: uname}
		}
		if sess := s.VerifySessionToken(c.Value); sess != nil {
			return sess
		}
	}
	return nil
}

func (s *Server) recordAuthFail(ip string) {
	if s.Limiter.RecordAuthFailure(ip) && s.Store != nil {
		det := fmt.Sprintf("ip=%s,lockout=%ds", ip, authLockoutSec)
		s.Store.LogAudit("AUTH_RATE_LIMIT", nil, &det, nil)
	}
}

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (*AdminPrincipal, bool) {
	ip := GetClientIP(r)
	if retry, ok := s.Limiter.CheckAuthAllowed(ip); !ok {
		writeDetailError(w, 429, fmt.Sprintf("Слишком много неудачных попыток входа. Повторите через %d сек.", retry))
		return nil, false
	}

	initData := strings.TrimSpace(r.Header.Get("X-Telegram-Init-Data"))
	if initData != "" {
		if initData == "dev_mode" {
			s.recordAuthFail(ip)
			writeDetailError(w, 401, "dev_mode authentication is disabled in production")
			return nil, false
		}
		u, err := s.verifyInitData(initData)
		if err != nil {
			s.recordAuthFail(ip)
			writeDetailError(w, 401, "Unauthorized: "+err.Error())
			return nil, false
		}
		if !s.Cfg.IsAdmin(u.ID) {
			s.recordAuthFail(ip)
			writeDetailError(w, 403, "Forbidden: Admin access required")
			return nil, false
		}
		s.Limiter.ClearAuthFailures(ip)
		fn := u.FirstName
		if fn == "" {
			fn = "Admin"
		}
		return &AdminPrincipal{ID: u.ID, AuthType: "telegram", FirstName: fn}, true
	}

	apiKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if apiKey != "" {
		if s.Cfg.AdminAPIKey != "" && subtle.ConstantTimeCompare([]byte(apiKey), []byte(s.Cfg.AdminAPIKey)) == 1 {
			s.Limiter.ClearAuthFailures(ip)
			return &AdminPrincipal{ID: s.Cfg.AdminID, AuthType: "api_key", FirstName: "API Admin"}, true
		}
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Invalid API key")
		return nil, false
	}

	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if aid, uname, _, ok := s.verifyTrackedSessionCookie(c.Value); ok {
			if uname == "" {
				uname = "Admin"
			}
			s.Limiter.ClearAuthFailures(ip)
			return &AdminPrincipal{ID: aid, AuthType: "session", FirstName: uname}, true
		}
		if sess := s.VerifySessionToken(c.Value); sess != nil {
			s.Limiter.ClearAuthFailures(ip)
			return sess, true
		}
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Session expired or invalid")
		return nil, false
	}

	writeDetailError(w, 401, "Missing authorization")
	return nil, false
}

func (s *Server) requireClient(w http.ResponseWriter, r *http.Request) (*ClientPrincipal, bool) {
	ip := GetClientIP(r)
	if retry, ok := s.Limiter.CheckAuthAllowed(ip); !ok {
		writeDetailError(w, 429, fmt.Sprintf("Слишком много неудачных попыток входа. Повторите через %d сек.", retry))
		return nil, false
	}
	initData := strings.TrimSpace(r.Header.Get("X-Telegram-Init-Data"))
	if initData == "" {
		writeDetailError(w, 401, "Missing X-Telegram-Init-Data")
		return nil, false
	}
	if initData == "dev_mode" {
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "dev_mode authentication is disabled in production")
		return nil, false
	}
	u, err := s.verifyInitData(initData)
	if err != nil {
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Unauthorized: "+err.Error())
		return nil, false
	}
	if u.ID <= 0 {
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Invalid Telegram user payload")
		return nil, false
	}
	s.Limiter.ClearAuthFailures(ip)
	return u, true
}
