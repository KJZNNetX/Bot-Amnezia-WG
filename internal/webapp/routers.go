package webapp

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var containerNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

func (s *Server) routeAPI(w http.ResponseWriter, r *http.Request, path string) {
	// --- Auth router (no requireAdmin) ---
	switch {
	case path == "/api/auth/status" && r.Method == http.MethodGet:
		s.handleAuthStatus(w, r)
		return
	case path == "/api/auth/login" && r.Method == http.MethodPost:
		s.handleAuthLogin(w, r)
		return
	case path == "/api/auth/logout" && r.Method == http.MethodPost:
		s.handleAuthLogout(w, r)
		return
	case path == "/api/auth/setup" && r.Method == http.MethodPost:
		s.handleAuthSetup(w, r)
		return
	}

	// --- Client Mini App router (requireClient) ---
	if strings.HasPrefix(path, "/api/client/") {
		cli, ok := s.requireClient(w, r)
		if !ok {
			return
		}
		switch {
		case path == "/api/client/profile" && r.Method == http.MethodGet:
			s.handleClientProfile(w, r, cli)
		case path == "/api/client/device/rename" && r.Method == http.MethodPost:
			s.handleClientRenameDevice(w, r, cli)
		case path == "/api/client/receipt" && r.Method == http.MethodPost:
			s.handleClientUploadReceipt(w, r, cli)
		case path == "/api/client/tickets" && r.Method == http.MethodGet:
			s.handleClientGetTickets(w, r, cli)
		case path == "/api/client/tickets" && r.Method == http.MethodPost:
			s.handleClientSendTicket(w, r, cli)
		case path == "/api/client/tickets/close" && r.Method == http.MethodPost:
			s.handleClientCloseTicket(w, r, cli)
		default:
			writeDetailError(w, 404, "Not Found")
		}
		return
	}

	// Check if route exists BEFORE or AFTER requireAdmin?
	// Note: test_api_404_not_found sends unauthenticated GET /api/nonexistent_route and expects 404 {"detail": "Not Found"}!
	if !isKnownAdminRoute(path, r.Method) {
		writeDetailError(w, 404, "Not Found")
		return
	}

	adm, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	switch {
	case path == "/api/webhook/status" && r.Method == http.MethodGet:
		s.handleWebhookStatus(w, r, adm)
	case path == "/api/webhook/setup" && r.Method == http.MethodPost:
		s.handleWebhookSetup(w, r, adm)
	case path == "/api/dashboard" && r.Method == http.MethodGet:
		s.handleDashboard(w, r)
	case path == "/api/events" && r.Method == http.MethodGet:
		s.handleSSEEvents(w, r)
	case path == "/api/servers" && r.Method == http.MethodGet:
		s.handleServers(w, r)
	case path == "/api/ping" && r.Method == http.MethodGet:
		s.handlePing(w, r)
	case path == "/api/ru_monitor" && r.Method == http.MethodGet:
		writeJSON(w, 200, s.VPN.GetServerMonitorData("RU", false))
	case path == "/api/users" && r.Method == http.MethodGet:
		s.handleUsersList(w, r)
	case path == "/api/users/sync" && r.Method == http.MethodPost:
		s.handleUsersSync(w, r, adm)
	case path == "/api/users/bulk" && r.Method == http.MethodPost:
		s.handleUsersBulk(w, r, adm)
	case path == "/api/vpn_containers" && r.Method == http.MethodGet:
		s.handleVPNContainers(w, r)
	case path == "/api/user/create" && r.Method == http.MethodPost:
		s.handleCreateUser(w, r, adm)
	case path == "/api/waiting_room" && r.Method == http.MethodGet:
		s.handleWaitingRoom(w, r)
	case path == "/api/pending_tg_users" && r.Method == http.MethodGet:
		list, _ := s.Store.GetPendingTGUsers()
		writeJSON(w, 200, list)
	case path == "/api/settings" && r.Method == http.MethodGet:
		s.handleGetSettings(w, r)
	case path == "/api/settings" && r.Method == http.MethodPost:
		s.handleSaveSettings(w, r, adm)
	case path == "/api/export/csv" && r.Method == http.MethodGet:
		s.handleExportCSV(w, r, adm)
	case path == "/api/export/backup" && r.Method == http.MethodGet:
		s.handleExportBackup(w, r, adm)
	case path == "/api/audit" && r.Method == http.MethodGet:
		s.handleAuditLog(w, r)
	case path == "/api/tickets" && r.Method == http.MethodGet:
		s.handleGetTickets(w, r)
	case path == "/api/auth/sessions" && r.Method == http.MethodGet:
		s.handleAuthSessionsList(w, r)
	case path == "/api/auth/sessions/revoke-all" && r.Method == http.MethodPost:
		s.handleAuthSessionsRevokeAll(w, r, adm)
	case strings.HasPrefix(path, "/api/auth/sessions/") && r.Method == http.MethodDelete:
		s.handleAuthSessionDelete(w, strings.TrimPrefix(path, "/api/auth/sessions/"), adm)
	case path == "/api/auth/2fa/setup" && r.Method == http.MethodPost:
		s.handle2FASetup(w, r)
	case path == "/api/auth/2fa/enable" && r.Method == http.MethodPost:
		s.handle2FAEnable(w, r, adm)
	case path == "/api/auth/2fa/disable" && r.Method == http.MethodPost:
		s.handle2FADisable(w, r, adm)
	case path == "/api/nodes" && r.Method == http.MethodGet:
		s.handleNodesList(w, r)
	case path == "/api/nodes" && r.Method == http.MethodPost:
		s.handleNodeUpsert(w, r, "", adm)
	case strings.HasPrefix(path, "/api/nodes/"):
		rest := strings.TrimPrefix(path, "/api/nodes/")
		if strings.HasSuffix(rest, "/pki") && r.Method == http.MethodPost {
			s.handleNodeIssuePKI(w, strings.TrimSuffix(rest, "/pki"), adm)
		} else if r.Method == http.MethodPut {
			s.handleNodeUpsert(w, r, rest, adm)
		} else if r.Method == http.MethodDelete {
			s.handleNodeDelete(w, rest, adm)
		} else {
			writeDetailError(w, 405, "Method Not Allowed")
		}
	case strings.HasPrefix(path, "/api/xray/native/"):
		s.dispatchNativeXrayRoute(w, r, path, adm)
	case path == "/api/xray/inbounds" && r.Method == http.MethodGet:
		s.handleXrayInbounds(w, r)
	case path == "/api/xray/client" && r.Method == http.MethodPost:
		s.handleXrayClientCreate(w, r, adm)
	case strings.HasPrefix(path, "/api/xray/client/"):
		rest := strings.TrimPrefix(path, "/api/xray/client/")
		if strings.HasSuffix(rest, "/qr") && r.Method == http.MethodGet {
			s.handleXrayClientQR(w, strings.TrimSuffix(rest, "/qr"))
		} else if r.Method == http.MethodDelete {
			s.handleXrayClientDelete(w, rest, adm)
		} else {
			writeDetailError(w, 405, "Method Not Allowed")
		}
	case path == "/api/broadcast" && r.Method == http.MethodPost:
		s.handleBroadcast(w, r, adm)
	case strings.HasPrefix(path, "/api/server/"):
		s.dispatchServerRoute(w, r, path, adm)
	case strings.HasPrefix(path, "/api/user/"):
		s.dispatchUserRoute(w, r, path, adm)
	case strings.HasPrefix(path, "/api/ticket/"):
		s.dispatchTicketRoute(w, r, path, adm)
	default:
		writeDetailError(w, 404, "Not Found")
	}
}

func isKnownAdminRoute(path, method string) bool {
	switch path {
	case "/api/webhook/status", "/api/dashboard", "/api/events", "/api/servers", "/api/ping", "/api/ru_monitor",
		"/api/users", "/api/vpn_containers", "/api/waiting_room", "/api/pending_tg_users",
		"/api/export/csv", "/api/export/backup", "/api/audit", "/api/tickets",
		"/api/auth/sessions", "/api/xray/inbounds":
		return method == http.MethodGet
	case "/api/webhook/setup", "/api/users/sync", "/api/users/bulk", "/api/user/create", "/api/broadcast",
		"/api/auth/sessions/revoke-all", "/api/auth/2fa/setup", "/api/auth/2fa/enable", "/api/auth/2fa/disable",
		"/api/xray/client":
		return method == http.MethodPost
	case "/api/settings", "/api/nodes":
		return method == http.MethodGet || method == http.MethodPost
	}
	if strings.HasPrefix(path, "/api/xray/native/") {
		return true
	}
	if strings.HasPrefix(path, "/api/xray/client/") {
		return method == http.MethodDelete || (method == http.MethodGet && strings.HasSuffix(path, "/qr"))
	}
	if strings.HasPrefix(path, "/api/auth/sessions/") && method == http.MethodDelete {
		return true
	}
	if strings.HasPrefix(path, "/api/nodes/") {
		return method == http.MethodPut || method == http.MethodDelete || (method == http.MethodPost && strings.HasSuffix(path, "/pki"))
	}
	if strings.HasPrefix(path, "/api/server/") {
		parts := strings.Split(strings.TrimPrefix(path, "/api/server/"), "/")
		if len(parts) == 2 {
			if method == http.MethodGet && (parts[1] == "monitor" || parts[1] == "history" || parts[1] == "services" || parts[1] == "logs") {
				return true
			}
			if method == http.MethodPost {
				return true
			}
		}
	}
	if strings.HasPrefix(path, "/api/user/") {
		parts := strings.Split(strings.TrimPrefix(path, "/api/user/"), "/")
		if len(parts) == 1 && method == http.MethodGet {
			return true
		}
		if len(parts) == 2 && parts[1] == "config" && method == http.MethodGet {
			return true
		}
		if len(parts) == 3 && parts[1] == "config" && parts[2] == "regenerate" && method == http.MethodPost {
			return true
		}
		if len(parts) == 2 && method == http.MethodPost {
			switch parts[1] {
			case "speed", "bind", "unbind", "rename", "extend", "delete", "register":
				return true
			}
		}
	}
	if strings.HasPrefix(path, "/api/ticket/") {
		parts := strings.Split(strings.TrimPrefix(path, "/api/ticket/"), "/")
		if len(parts) == 2 && method == http.MethodPost {
			switch parts[1] {
			case "reply", "close", "delete":
				return true
			}
		}
	}
	return false
}

// --- Auth handlers ---

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	hasAcc := false
	totpEn := false
	accUser := ""
	if s.Store != nil {
		if acc, err := s.Store.GetFirstAdminAccount(); err == nil && acc != nil {
			hasAcc = true
			totpEn = acc.TOTPEnabled
			accUser = acc.Username
		}
	}
	adm := s.TryGetAuthenticatedAdmin(r)
	if adm == nil {
		writeJSON(w, 200, map[string]any{
			"authenticated":        false,
			"has_password_account": hasAcc,
			"totp_enabled":         totpEn,
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"authenticated":        true,
		"admin_id":             adm.ID,
		"auth_type":            adm.AuthType,
		"first_name":           adm.FirstName,
		"username":             accUser,
		"has_password_account": hasAcc,
		"totp_enabled":         totpEn,
		"version":              s.Cfg.Version,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := GetClientIP(r)
	if retry, ok := s.Limiter.CheckAuthAllowed(ip); !ok {
		writeDetailError(w, 429, fmt.Sprintf("Слишком много неудачных попыток входа. Повторите через %d сек.", retry))
		return
	}
	var payload struct {
		APIKey   string `json:"api_key"`
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeDetailError(w, 422, "Invalid login payload")
		return
	}

	// Mode 1: Username + Password (+ optional TOTP 2FA)
	if strings.TrimSpace(payload.Username) != "" {
		if len(payload.Username) > 64 || len(payload.Password) == 0 || len(payload.Password) > 128 {
			writeDetailError(w, 422, "Invalid credentials format")
			return
		}
		acc, err := s.Store.GetAdminAccountByUsername(payload.Username)
		if err != nil || acc == nil || !VerifyPassword(payload.Password, acc.PasswordHash) {
			s.recordAuthFail(ip)
			writeDetailError(w, 401, "Неверный логин или пароль")
			return
		}
		if acc.TOTPEnabled {
			if strings.TrimSpace(payload.TOTPCode) == "" {
				writeJSON(w, 401, map[string]any{"detail": "Введите 6-значный код 2FA", "totp_required": true})
				return
			}
			if !VerifyTOTP(acc.TOTPSecret, payload.TOTPCode, time.Now()) {
				s.recordAuthFail(ip)
				writeJSON(w, 401, map[string]any{"detail": "Неверный код 2FA", "totp_required": true})
				return
			}
		}
		s.Limiter.ClearAuthFailures(ip)
		s.issueTrackedSession(w, r, s.Cfg.AdminID, acc.Username)
		det := "ip=" + ip + ",user=" + acc.Username
		aid := s.Cfg.AdminID
		s.Store.LogAudit("AUTH_LOGIN", nil, &det, &aid)
		writeJSON(w, 200, map[string]any{
			"ok":        true,
			"admin_id":  s.Cfg.AdminID,
			"username":  acc.Username,
			"auth_type": "session",
		})
		return
	}

	// Mode 2: API Key login (backward compatible)
	key := strings.TrimSpace(payload.APIKey)
	if key == "" || len(key) > 256 {
		writeDetailError(w, 422, "Invalid login payload")
		return
	}
	if s.Cfg.AdminAPIKey == "" || subtle.ConstantTimeCompare([]byte(key), []byte(s.Cfg.AdminAPIKey)) != 1 {
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Неверный ключ доступа")
		return
	}
	s.Limiter.ClearAuthFailures(ip)
	s.issueTrackedSession(w, r, s.Cfg.AdminID, "Admin")
	if s.Store != nil {
		det := "ip=" + ip + ",via=api_key"
		aid := s.Cfg.AdminID
		s.Store.LogAudit("AUTH_LOGIN", nil, &det, &aid)
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"admin_id":  s.Cfg.AdminID,
		"auth_type": "session",
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	adm := s.TryGetAuthenticatedAdmin(r)
	if c, err := r.Cookie(SessionCookieName); err == nil && s.Store != nil {
		if _, _, sid, ok := s.verifyTrackedSessionCookie(c.Value); ok {
			_ = s.Store.DeleteAdminSession(sid)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
	})
	if adm != nil && s.Store != nil {
		det := "ip=" + GetClientIP(r)
		s.Store.LogAudit("AUTH_LOGOUT", nil, &det, &adm.ID)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- Webhook handlers ---

func (s *Server) handleWebhookStatus(w http.ResponseWriter, _ *http.Request, _ *AdminPrincipal) {
	if s.Bot == nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "Бот не инициализирован"})
		return
	}
	info, err := s.Bot.GetWebhookInfo()
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "Не удалось получить статус webhook"})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                     true,
		"url":                    info.URL,
		"has_custom_certificate": info.HasCustomCertificate,
		"pending_update_count":   info.PendingUpdateCount,
		"last_error_date":        info.LastErrorDate,
		"last_error_message":     info.LastErrorMessage,
		"max_connections":        info.MaxConnections,
	})
}

func (s *Server) handleWebhookSetup(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		URL string `json:"url"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	targetURL := strings.TrimRight(strings.TrimSpace(body.URL), "/")
	if targetURL == "" {
		targetURL = strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")
	}
	if targetURL == "" {
		writeDetailError(w, 400, "Missing url")
		return
	}
	parsed, err := url.Parse(targetURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		writeDetailError(w, 400, "Webhook URL must be a valid https:// address")
		return
	}
	fullURL := targetURL + "/webhook/telegram"
	ok := true
	if s.Bot != nil {
		_ = s.Bot.DeleteWebhook()
		res, serr := s.Bot.SetWebhook(fullURL, os.Getenv("WEBHOOK_SECRET"), 40)
		if serr != nil {
			writeDetailError(w, 500, "Не удалось настроить webhook")
			return
		}
		ok = res
	}
	if s.Store != nil {
		det := "url=" + fullURL
		s.Store.LogAudit("WEBHOOK_SETUP", nil, &det, &adm.ID)
	}
	writeJSON(w, 200, map[string]any{"ok": ok, "webhook_url": fullURL})
}

// --- Dashboard & Servers ---
