package webapp

import (
	"bytes"
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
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
	case "/api/webhook/status", "/api/dashboard", "/api/servers", "/api/ping", "/api/ru_monitor",
		"/api/users", "/api/vpn_containers", "/api/waiting_room", "/api/pending_tg_users",
		"/api/export/csv", "/api/export/backup", "/api/audit", "/api/tickets":
		return method == http.MethodGet
	case "/api/webhook/setup", "/api/users/sync", "/api/users/bulk", "/api/user/create", "/api/broadcast":
		return method == http.MethodPost
	case "/api/settings":
		return method == http.MethodGet || method == http.MethodPost
	}
	if strings.HasPrefix(path, "/api/server/") {
		parts := strings.Split(strings.TrimPrefix(path, "/api/server/"), "/")
		if len(parts) == 2 {
			if method == http.MethodGet && (parts[1] == "monitor" || parts[1] == "history" || parts[1] == "services") {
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
	adm := s.TryGetAuthenticatedAdmin(r)
	if adm == nil {
		writeJSON(w, 200, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"authenticated": true,
		"admin_id":      adm.ID,
		"auth_type":     adm.AuthType,
		"first_name":    adm.FirstName,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := GetClientIP(r)
	if retry, ok := s.Limiter.CheckAuthAllowed(ip); !ok {
		writeDetailError(w, 429, fmt.Sprintf("Слишком много неудачных попыток входа. Повторите через %d сек.", retry))
		return
	}
	var payload struct {
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.APIKey) == "" || len(payload.APIKey) > 256 {
		writeDetailError(w, 422, "Invalid login payload")
		return
	}
	key := strings.TrimSpace(payload.APIKey)
	if s.Cfg.AdminAPIKey == "" || subtle.ConstantTimeCompare([]byte(key), []byte(s.Cfg.AdminAPIKey)) != 1 {
		s.recordAuthFail(ip)
		writeDetailError(w, 401, "Неверный ключ доступа")
		return
	}
	s.Limiter.ClearAuthFailures(ip)
	tok := s.CreateSessionToken(s.Cfg.AdminID, SessionTTLSeconds)
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   SessionTTLSeconds,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   IsHTTPSRequest(r),
	})
	if s.Store != nil {
		det := "ip=" + ip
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

func formatSummaryNode(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{"cpu": nil, "ram": nil, "disk": nil, "uptime": nil, "online": false}
	}
	return map[string]any{
		"cpu":    m["cpu"],
		"ram":    m["ram"],
		"disk":   m["disk"],
		"uptime": m["uptime"],
		"online": true,
	}
}

func (s *Server) nodeMetrics(c *config.NodeSpec) map[string]any {
	if c == nil {
		return nil
	}
	if c.Host == "local" {
		return s.VPN.GetLocalMetrics()
	}
	return s.VPN.GetNodeMetrics(c)
}

func (s *Server) handleDashboard(w http.ResponseWriter, _ *http.Request) {
	var seCont, ruCont *config.NodeSpec
	for i := range s.Cfg.Nodes {
		if seCont == nil && vpn.IsSENode(s.Cfg.Nodes[i]) {
			seCont = &s.Cfg.Nodes[i]
		}
		if ruCont == nil && vpn.IsRUNode(s.Cfg.Nodes[i]) {
			ruCont = &s.Cfg.Nodes[i]
		}
	}
	stats := s.VPN.GetVPNStats(false)
	allUsers, _ := s.Store.GetAllUsers()
	online := 0
	for _, u := range stats {
		if u.OnlineEmoji == "🟢" || u.OnlineEmoji == "🟡" {
			online++
		}
	}
	total := len(allUsers)
	if total == 0 {
		total = len(stats)
	}
	var seM, ruM map[string]any
	if seCont != nil {
		seM = s.nodeMetrics(seCont)
	}
	if ruCont != nil {
		ruM = s.nodeMetrics(ruCont)
	} else if seCont == nil || seCont.Host != "local" {
		ruM = s.VPN.GetLocalMetrics()
	}
	writeJSON(w, 200, map[string]any{
		"online": online,
		"total":  total,
		"se":     formatSummaryNode(seM),
		"ru":     formatSummaryNode(ruM),
	})
}

func floatVal(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case int:
		return float64(x)
	case int64:
		return float64(x)
	}
	return 0
}

func (s *Server) handleServers(w http.ResponseWriter, _ *http.Request) {
	var nodesData []map[string]any
	for i := range s.Cfg.Nodes {
		c := &s.Cfg.Nodes[i]
		m := s.nodeMetrics(c)
		alias := c.Alias
		if alias == "" {
			alias = "Server"
		}
		cid := c.ID
		if cid == "" {
			cid = alias
		}
		item := map[string]any{
			"id":        cid,
			"name":      alias,
			"alias":     alias,
			"host":      c.Host,
			"port":      c.Port,
			"container": c.Name,
			"online":    m != nil,
			"cpu":       0.0,
			"ram":       0.0,
			"ram_used":  0.0,
			"ram_total": 0.0,
			"disk":      0.0,
			"uptime":    "Офлайн",
			"net_recv":  0,
			"net_sent":  0,
		}
		if m != nil {
			item["cpu"] = floatVal(m["cpu"])
			item["ram"] = m["ram"]
			item["ram_used"] = m["ram_used"]
			item["ram_total"] = m["ram_total"]
			item["disk"] = m["disk"]
			if u, ok := m["uptime"].(string); ok && u != "" {
				item["uptime"] = u
			}
			item["net_recv"] = m["net_recv"]
			item["net_sent"] = m["net_sent"]
		}
		nodesData = append(nodesData, item)
	}
	if nodesData == nil {
		nodesData = []map[string]any{}
	}
	var seData, ruData any
	for _, n := range nodesData {
		nameU := strings.ToUpper(fmt.Sprint(n["name"]))
		if seData == nil && strings.Contains(nameU, "SE") {
			seData = n
		}
		if ruData == nil && strings.Contains(nameU, "RU") {
			ruData = n
		}
	}
	if seData == nil && len(nodesData) > 0 {
		seData = nodesData[0]
	}
	if ruData == nil && len(nodesData) > 1 {
		ruData = nodesData[1]
	}
	writeJSON(w, 200, map[string]any{
		"servers": nodesData,
		"se":      seData,
		"ru":      ruData,
	})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	serverQ := r.URL.Query().Get("server")
	hosts := []string{"8.8.8.8", "1.1.1.1", "77.88.8.8", "telegram.org", "instagram.com"}
	labels := []string{"Google", "Cloudflare", "Yandex", "Telegram", "Instagram"}
	var target *config.NodeSpec
	for i := range s.Cfg.Nodes {
		if s.Cfg.Nodes[i].Alias == serverQ || s.Cfg.Nodes[i].ID == serverQ {
			target = &s.Cfg.Nodes[i]
			break
		}
	}
	if target == nil && len(s.Cfg.Nodes) > 0 {
		target = &s.Cfg.Nodes[0]
	}
	pings := s.VPN.GetNodePing(target)
	res := make([]map[string]any, 0, len(labels))
	for i, lbl := range labels {
		var ms any
		if i < len(pings) && pings[i] != "" && pings[i] != "timeout" {
			if f, err := strconv.ParseFloat(pings[i], 64); err == nil {
				ms = f
			}
		}
		res = append(res, map[string]any{"host": hosts[i], "label": lbl, "ms": ms})
	}
	writeJSON(w, 200, res)
}

func (s *Server) dispatchServerRoute(w http.ResponseWriter, r *http.Request, path string, adm *AdminPrincipal) {
	parts := strings.Split(strings.TrimPrefix(path, "/api/server/"), "/")
	if len(parts) != 2 {
		writeDetailError(w, 404, "Not Found")
		return
	}
	side, action := parts[0], parts[1]
	if r.Method == http.MethodGet {
		switch action {
		case "monitor":
			writeJSON(w, 200, s.VPN.GetServerMonitorData(side, false))
		case "history":
			hours, err := strconv.Atoi(r.URL.Query().Get("hours"))
			if err != nil || hours <= 0 {
				hours = 24
			}
			if hours > 168 {
				hours = 168
			}
			hist, _ := s.Store.GetServerHistory(side, hours)
			if len(hist) == 0 {
				sideU := strings.ToUpper(side)
				for _, c := range s.Cfg.Nodes {
					if c.ID == side || strings.Contains(strings.ToUpper(c.Alias), sideU) {
						hist, _ = s.Store.GetServerHistory(c.Alias, hours)
						break
					}
				}
			}
			if hist == nil {
				hist = []db.ServerStat{}
			}
			writeJSON(w, 200, hist)
		case "services":
			s.handleServerServices(w, side)
		default:
			writeDetailError(w, 404, "Not Found")
		}
		return
	}
	if r.Method == http.MethodPost {
		s.handleServerAction(w, side, action, adm)
		return
	}
	writeDetailError(w, 405, "Method Not Allowed")
}

func (s *Server) resolveTargetSide(side string) (*config.NodeSpec, bool, bool) {
	sideU := strings.ToUpper(side)
	var target *config.NodeSpec
	for i := range s.Cfg.Nodes {
		c := &s.Cfg.Nodes[i]
		idU := strings.ToUpper(c.ID)
		alU := strings.ToUpper(c.Alias)
		if idU == sideU || alU == sideU || (idU != "" && strings.Contains(idU, sideU)) || (alU != "" && strings.Contains(alU, sideU)) {
			target = c
			break
		}
	}
	isRU := sideU == "RU" || strings.Contains(sideU, "RU") || (target != nil && vpn.IsRUNode(*target))
	isSE := sideU == "SE" || strings.Contains(sideU, "SE") || (target != nil && vpn.IsSENode(*target))
	return target, isRU, isSE
}

func (s *Server) handleServerServices(w http.ResponseWriter, side string) {
	target, isRU, _ := s.resolveTargetSide(side)
	var services []map[string]any

	if target != nil && target.Host != "local" && s.VPN.HasAgent(target) {
		cName := target.Name
		if cName == "" {
			cName = "amnezia-awg2"
		}
		ag := s.VPN.AgentRequest(target, http.MethodGet, "/services?container="+url.QueryEscape(cName), nil, 6*time.Second)
		st := "stopped"
		if v, ok := ag["container"].(string); ok && v != "" {
			st = v
		}
		lbl := "🔄 Запуск"
		if st == "running" {
			lbl = "🔄 Рестарт"
		}
		services = append(services, map[string]any{
			"name":         fmt.Sprintf("AmneziaWG (%s)", cName),
			"status":       st,
			"action":       "restart_container",
			"action_label": lbl,
		})
		if isRU {
			xst, _ := ag["xray"].(string)
			if xst == "" {
				xst = "unknown"
			}
			services = append(services, map[string]any{"name": "Xray Bridge (RU)", "status": xst, "action": "restart_xray", "action_label": "🔄 Рестарт"})
			if dst, _ := ag["dnsmasq"].(string); dst != "" && dst != "inactive" {
				services = append(services, map[string]any{"name": "DNS (dnsmasq)", "status": dst, "action": nil, "action_label": nil})
			}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "side": side, "services": services})
		return
	}

	if target != nil {
		cName := target.Name
		if cName == "" {
			cName = "amnezia-awg2"
		}
		st := "stopped"
		if target.Host == "local" {
			if out, err := exec.Command("docker", "inspect", "--format", "{{.State.Status}}", cName).Output(); err == nil {
				if v := strings.TrimSpace(string(out)); v != "" {
					st = v
				}
			}
		} else if out, ok := s.VPN.RunSSHCmd(target.Host, target.PortStr(), "sudo docker inspect --format '{{.State.Status}}' "+vpn.ShellQuote(cName)+" 2>/dev/null || echo stopped", 8*time.Second, target.User); ok && out != "" {
			st = strings.Fields(out)[0]
		}
		lbl := "🔄 Запуск"
		if st == "running" {
			lbl = "🔄 Рестарт"
		}
		services = append(services, map[string]any{
			"name":         fmt.Sprintf("AmneziaWG (%s)", cName),
			"status":       st,
			"action":       "restart_container",
			"action_label": lbl,
		})

		if target.Host == "local" {
			dockerStatus := func(name string) string {
				if out, err := exec.Command("docker", "inspect", "--format", "{{.State.Status}}", name).Output(); err == nil {
					return strings.TrimSpace(string(out))
				}
				return ""
			}
			systemdStatus := func(unit string) string {
				if out, err := exec.Command("systemctl", "is-active", unit).Output(); err == nil {
					if v := strings.TrimSpace(string(out)); v != "" {
						return v
					}
				}
				return "inactive"
			}

			xuiSt := dockerStatus("3x-ui")
			if xuiSt == "" {
				xuiSt = systemdStatus("x-ui")
			}
			if xuiSt != "inactive" {
				services = append(services, map[string]any{"name": "3X-UI (VLESS)", "status": xuiSt, "action": "restart_xui", "action_label": "🔄 Рестарт"})
			}

			xraySt := dockerStatus("xray")
			if xraySt == "" {
				xraySt = systemdStatus("xray")
			}
			if xraySt != "inactive" || isRU {
				services = append(services, map[string]any{"name": "Xray Core", "status": xraySt, "action": "restart_xray", "action_label": "🔄 Рестарт"})
			}

			for _, botSvc := range []string{"vpn-bot", "msk_bot"} {
				if bst := systemdStatus(botSvc); bst != "inactive" {
					services = append(services, map[string]any{"name": fmt.Sprintf("Telegram-бот (%s)", botSvc), "status": bst, "action": "restart_bot", "action_label": "🔄 Рестарт"})
					break
				}
			}

			if cfSt := systemdStatus("cloudflared"); cfSt != "inactive" {
				services = append(services, map[string]any{"name": "Cloudflare Tunnel", "status": cfSt, "action": nil, "action_label": nil})
			}
		}
	}
	if services == nil {
		services = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "side": side, "services": services})
}

func (s *Server) checkDangerousCooldown(key string) bool {
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	if last, ok := s.cooldownTS[key]; ok && time.Since(last) < 30*time.Second {
		return false
	}
	s.cooldownTS[key] = time.Now()
	return true
}

func (s *Server) handleServerAction(w http.ResponseWriter, side, action string, adm *AdminPrincipal) {
	target, isRU, isSE := s.resolveTargetSide(side)
	if target == nil && !isRU && !isSE {
		writeDetailError(w, 400, "Unknown server")
		return
	}
	allowed := map[string]bool{"restart_container": true, "reboot": true, "ping": true, "restart_xui": true, "restart_xray": true, "restart_bot": true}
	if !allowed[action] {
		writeDetailError(w, 400, "Unknown action")
		return
	}
	if action != "ping" && !s.checkDangerousCooldown(side+"_"+action) {
		writeDetailError(w, 429, "Подождите 30 секунд перед повторным действием")
		return
	}

	switch action {
	case "restart_container":
		if target != nil {
			cName := strings.TrimSpace(target.Name)
			if !containerNameRe.MatchString(cName) {
				writeDetailError(w, 400, "Invalid container name")
				return
			}
			tCopy := *target
			go func() {
				if tCopy.Host == "local" {
					_ = exec.Command("docker", "restart", cName).Run()
				} else if s.VPN.HasAgent(&tCopy) {
					s.VPN.AgentRequest(&tCopy, http.MethodPost, "/service/restart", map[string]any{"container": cName}, 25*time.Second)
				} else {
					_, _ = s.VPN.RunSSHCmd(tCopy.Host, tCopy.PortStr(), "sudo docker restart "+vpn.ShellQuote(cName), 20*time.Second, tCopy.User)
				}
				time.Sleep(3 * time.Second)
				s.VPN.AutoApplyQoS()
			}()
			det := "server=" + target.Alias
			s.Store.LogAudit("RESTART_CONTAINER_"+cName, nil, &det, &adm.ID)
			writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Контейнер %s на %s перезапускается (~5 сек)", cName, target.Alias)})
			return
		}
	case "reboot":
		if target != nil {
			tCopy := *target
			if tCopy.Host == "local" {
				_ = exec.Command("sudo", "reboot").Start()
			} else if s.VPN.HasAgent(&tCopy) {
				s.VPN.AgentRequest(&tCopy, http.MethodPost, "/system/reboot", map[string]any{}, 10*time.Second)
			} else {
				go func() { _, _ = s.VPN.RunSSHCmd(tCopy.Host, tCopy.PortStr(), "sudo reboot", 10*time.Second, tCopy.User) }()
			}
			det := "side=" + side
			s.Store.LogAudit("REBOOT_"+target.Alias, nil, &det, &adm.ID)
			writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Сервер %s уходит в перезагрузку", target.Alias)})
			return
		}
	case "restart_xui", "restart_xray":
		cont := "3x-ui"
		unit := "x-ui"
		auditAct := "RESTART_3XUI"
		label := "3X-UI"
		if action == "restart_xray" {
			cont, unit, auditAct, label = "xray", "xray", "RESTART_XRAY", "Xray"
		}
		srvLbl := "local"
		if target != nil {
			srvLbl = target.Alias
			tCopy := *target
			go func() {
				if tCopy.Host == "local" {
					if exec.Command("docker", "inspect", cont).Run() == nil {
						_ = exec.Command("docker", "restart", cont).Run()
					} else {
						_ = exec.Command("sudo", "systemctl", "restart", unit).Run()
					}
				} else if s.VPN.HasAgent(&tCopy) {
					s.VPN.AgentRequest(&tCopy, http.MethodPost, "/service/restart", map[string]any{"container": cont, "service": unit}, 25*time.Second)
				} else {
					_, _ = s.VPN.RunSSHCmd(tCopy.Host, tCopy.PortStr(), fmt.Sprintf("if sudo docker inspect %s >/dev/null 2>&1; then sudo docker restart %s; else sudo systemctl restart %s; fi", cont, cont, unit), 20*time.Second, tCopy.User)
				}
			}()
		}
		det := "server=" + srvLbl
		s.Store.LogAudit(auditAct, nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("%s на %s перезапускается (~3 сек)", label, srvLbl)})
		return
	case "restart_bot":
		if target != nil && target.Host != "local" {
			writeJSON(w, 200, map[string]any{"ok": false, "msg": "Telegram-бот работает на управляющем сервере (local)"})
			return
		}
		svcName := "vpn-bot"
		if _, err := os.Stat("/etc/systemd/system/msk_bot.service"); err == nil {
			svcName = "msk_bot"
		}
		go func() {
			time.Sleep(time.Second)
			_ = exec.Command("sudo", "systemctl", "restart", svcName).Run()
		}()
		det := "service=" + svcName
		s.Store.LogAudit("RESTART_BOT", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Telegram бот (%s) перезапускается (~2 сек)", svcName)})
		return
	case "ping":
		host := "8.8.8.8"
		if isSE {
			if s.Cfg.SEHost != "" {
				host = s.Cfg.SEHost
			} else {
				host = "1.1.1.1"
			}
		}
		out, err := exec.Command("ping", "-c", "2", "-W", "2", host).CombinedOutput()
		if err != nil && len(out) == 0 {
			writeJSON(w, 200, map[string]any{"ok": false, "msg": "Ошибка выполнения ping"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Пинг до %s:\n%s", host, string(out))})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": false, "msg": "Действие не выполнено"})
}

// --- Subscribers & Waiting Room ---

func pyFloorDays(d time.Duration) int {
	return int(math.Floor(d.Hours() / 24.0))
}

func formatPaidStatus(paid string) (string, any) {
	if paid == "" {
		return "", nil
	}
	exp, err := db.ParsePaidUntil(paid)
	if err != nil {
		if len(paid) > 10 {
			return paid[:10], nil
		}
		return paid, nil
	}
	if exp.Year() >= 2099 {
		return "♾️ Бессрочно", nil
	}
	dl := pyFloorDays(time.Until(exp))
	if dl < 0 {
		return fmt.Sprintf("🔴 Просрочен (%d дн.)", -dl), dl
	}
	if dl <= 3 {
		return fmt.Sprintf("🟡 %s (%d дн.)", exp.Format("02.01.2006"), dl), dl
	}
	return fmt.Sprintf("🟢 %s (%d дн.)", exp.Format("02.01.2006"), dl), dl
}

func (s *Server) validateIPParam(w http.ResponseWriter, raw string) (string, bool) {
	ip := strings.TrimSpace(strings.ReplaceAll(raw, "-", "."))
	if !vpn.ValidateVPNIP(ip, s.Cfg.VPNSubnet) {
		writeDetailError(w, 400, "Invalid IP")
		return "", false
	}
	return ip, true
}

func (s *Server) handleUsersList(w http.ResponseWriter, _ *http.Request) {
	stats := s.VPN.GetVPNStats(false)
	dbMap, _ := s.Store.GetAllUsers()
	seen := make(map[string]bool)
	result := make([]map[string]any, 0, len(stats)+len(dbMap))

	for _, u := range stats {
		if u.IP == "" {
			continue
		}
		seen[u.IP] = true
		srv := u.ServerAlias
		if srv == "" {
			srv = "Неизвестно"
		}
		du := dbMap[u.IP]
		alias := du.Alias
		if alias == "" {
			alias = u.DBAlias
		}
		if alias == "" {
			alias = "Новый пользователь"
		}
		spd := du.SpeedLimit
		if spd == "" {
			spd = u.SpeedLimit
		}
		if spd == "" {
			spd = "max"
		}
		paid := du.PaidUntil
		disp, dl := formatPaidStatus(paid)
		var tgID any
		if du.TGUserID != nil {
			tgID = *du.TGUserID
		}
		result = append(result, map[string]any{
			"ip":           u.IP,
			"alias":        alias,
			"server":       srv,
			"online_emoji": u.OnlineEmoji,
			"last_seen":    u.LastSeen,
			"downloaded":   u.Downloaded,
			"uploaded":     u.Uploaded,
			"total_bytes":  u.TotalBytes,
			"speed_limit":  spd,
			"tg_id":        tgID,
			"paid_until":   paid,
			"paid_display": disp,
			"days_left":    dl,
			"handshake_ts": u.HandshakeTS,
			"endpoint":     u.Endpoint,
		})
	}

	var extraIPs []string
	for ip := range dbMap {
		if !seen[ip] {
			extraIPs = append(extraIPs, ip)
		}
	}
	sort.Strings(extraIPs)
	for _, ip := range extraIPs {
		du := dbMap[ip]
		srv := du.Protocol
		if srv == "" {
			srv = "Неизвестно"
		}
		alias := du.Alias
		if alias == "" {
			alias = "Новый пользователь"
		}
		spd := du.SpeedLimit
		if spd == "" {
			spd = "max"
		}
		disp, dl := formatPaidStatus(du.PaidUntil)
		var tgID any
		if du.TGUserID != nil {
			tgID = *du.TGUserID
		}
		result = append(result, map[string]any{
			"ip":           ip,
			"alias":        alias,
			"server":       srv,
			"online_emoji": "⚫",
			"last_seen":    "Никогда",
			"downloaded":   "0 Б",
			"uploaded":     "0 Б",
			"total_bytes":  0,
			"speed_limit":  spd,
			"tg_id":        tgID,
			"paid_until":   du.PaidUntil,
			"paid_display": disp,
			"days_left":    dl,
			"handshake_ts": 0,
			"endpoint":     "(none)",
		})
	}
	writeJSON(w, 200, result)
}

func (s *Server) dispatchUserRoute(w http.ResponseWriter, r *http.Request, path string, adm *AdminPrincipal) {
	parts := strings.Split(strings.TrimPrefix(path, "/api/user/"), "/")
	if len(parts) == 0 {
		writeDetailError(w, 404, "Not Found")
		return
	}
	ip, ok := s.validateIPParam(w, parts[0])
	if !ok {
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		s.handleUserDetail(w, r, ip)
		return
	}
	if len(parts) == 2 && parts[1] == "config" && r.Method == http.MethodGet {
		s.handleGetUserConfig(w, r, ip)
		return
	}
	if len(parts) == 3 && parts[1] == "config" && parts[2] == "regenerate" && r.Method == http.MethodPost {
		s.handleRegenerateConfig(w, r, ip, adm)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "speed":
			s.handleSetSpeed(w, r, ip, adm)
		case "bind":
			s.handleBindUser(w, r, ip, adm)
		case "unbind":
			s.handleUnbindUser(w, ip, adm)
		case "rename":
			s.handleRenameUser(w, r, ip, adm)
		case "extend":
			s.handleExtendUser(w, r, ip, adm)
		case "delete":
			s.handleDeleteUser(w, r, ip, adm)
		case "register":
			s.handleRegisterUser(w, r, ip, adm)
		default:
			writeDetailError(w, 404, "Not Found")
		}
		return
	}
	writeDetailError(w, 404, "Not Found")
}

func (s *Server) handleUserDetail(w http.ResponseWriter, r *http.Request, ip string) {
	srvQ := r.URL.Query().Get("server")
	user, _ := s.Store.GetUserByIP(ip)
	stats := s.VPN.GetVPNStats(false)
	var stat *vpn.PeerStat
	for i := range stats {
		if stats[i].IP == ip {
			if srvQ == "" || stats[i].ServerAlias == srvQ || strings.Contains(stats[i].ServerAlias, srvQ) || strings.Contains(srvQ, stats[i].ServerAlias) {
				stat = &stats[i]
				break
			}
		}
	}
	if stat == nil {
		for i := range stats {
			if stats[i].IP == ip {
				stat = &stats[i]
				break
			}
		}
	}
	if user == nil && stat == nil {
		writeDetailError(w, 404, "User not found")
		return
	}
	paid := ""
	alias := ""
	spd := "max"
	var tgID any
	srv := srvQ
	if user != nil {
		paid = user.PaidUntil
		alias = user.Alias
		if user.SpeedLimit != "" {
			spd = user.SpeedLimit
		}
		if user.TGUserID != nil {
			tgID = *user.TGUserID
		}
		if srv == "" {
			srv = user.Protocol
		}
	}
	emoji := "⚫"
	lastSeen := "Неизвестно"
	dlStr := "—"
	ulStr := "—"
	var hs int64
	ep := "(none)"
	if stat != nil {
		if srv == "" {
			srv = stat.ServerAlias
		}
		emoji = stat.OnlineEmoji
		lastSeen = stat.LastSeen
		dlStr = stat.Downloaded
		ulStr = stat.Uploaded
		hs = stat.HandshakeTS
		ep = stat.Endpoint
	}
	disp, dl := formatPaidStatus(paid)
	writeJSON(w, 200, map[string]any{
		"ip":           ip,
		"alias":        alias,
		"server":       srv,
		"online_emoji": emoji,
		"last_seen":    lastSeen,
		"downloaded":   dlStr,
		"uploaded":     ulStr,
		"speed_limit":  spd,
		"tg_id":        tgID,
		"paid_until":   paid,
		"paid_display": disp,
		"days_left":    dl,
		"handshake_ts": hs,
		"endpoint":     ep,
	})
}

func (s *Server) handleGetUserConfig(w http.ResponseWriter, r *http.Request, ip string) {
	srvQ := r.URL.Query().Get("server")
	user, _ := s.Store.GetUserByIP(ip)
	targetSrv := srvQ
	alias := "Абонент"
	if user != nil {
		if user.Alias != "" {
			alias = user.Alias
		}
		if targetSrv == "" {
			targetSrv = user.Protocol
		}
	}
	confText := ""
	confDir := filepath.Join(s.Cfg.DataDir, "configs")
	if entries, err := os.ReadDir(confDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ip+"_") && strings.HasSuffix(name, ".conf") {
				if srvQ != "" {
					tag := vpn.ServerTag(srvQ, s.Cfg.Nodes)
					if tag != "" && !strings.Contains(strings.ToUpper(name), strings.ToUpper(tag)) {
						continue
					}
				}
				if raw, rerr := os.ReadFile(filepath.Join(confDir, name)); rerr == nil {
					confText = string(raw)
					break
				}
			}
		}
	}
	if confText == "" {
		confText = s.Store.GetUserConfig(ip)
	}
	link := ""
	qrConf := ""
	qrLink := ""
	if confText != "" {
		srvLbl := targetSrv
		if srvLbl == "" {
			srvLbl = "VPN"
		}
		link = vpn.ConfToAmneziaVPNLink(confText, alias, srvLbl, s.Cfg.SEHost)
		qrConf = vpn.GenerateQRBase64(confText)
		qrLink = vpn.GenerateQRBase64(link)
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"has_config": confText != "",
		"conf":       confText,
		"link":       link,
		"qr_conf":    qrConf,
		"qr_link":    qrLink,
		"ip":         ip,
		"alias":      alias,
		"protocol":   targetSrv,
	})
}

func (s *Server) resolveContainer(hint, name string) *config.NodeSpec {
	if name != "" && hint != "" {
		for i := range s.Cfg.Nodes {
			if s.Cfg.Nodes[i].Name == name && s.Cfg.Nodes[i].Alias == hint {
				return &s.Cfg.Nodes[i]
			}
		}
	}
	if hint != "" {
		for i := range s.Cfg.Nodes {
			c := &s.Cfg.Nodes[i]
			if c.Alias == hint || c.ID == hint || (name != "" && c.Name == name) {
				return c
			}
			if (strings.Contains(hint, "RU") && strings.Contains(c.Alias, "RU")) || (strings.Contains(hint, "SE") && strings.Contains(c.Alias, "SE")) {
				return c
			}
		}
	}
	if len(s.Cfg.Nodes) > 0 {
		return &s.Cfg.Nodes[0]
	}
	return nil
}

func (s *Server) computeWGPubKey(cont *config.NodeSpec, privKey string) (string, error) {
	clean := strings.TrimSpace(privKey)
	if !vpn.WGKeyRe.MatchString(clean) {
		return "", fmt.Errorf("invalid private key")
	}
	res := s.VPN.RunVPNCmd(cont, []string{"sh", "-c", fmt.Sprintf("printf '%%s\\n' %s | awg pubkey", vpn.ShellQuote(clean))}, 10*time.Second)
	if res == nil || res.ReturnCode != 0 {
		return "", fmt.Errorf("awg pubkey failed")
	}
	pub := strings.TrimSpace(res.Stdout)
	if !vpn.WGKeyRe.MatchString(pub) {
		return "", fmt.Errorf("invalid public key output")
	}
	return pub, nil
}

func (s *Server) handleRegenerateConfig(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	user, _ := s.Store.GetUserByIP(ip)
	if user == nil {
		writeDetailError(w, 404, "Пользователь не найден")
		return
	}
	hint := r.URL.Query().Get("server")
	if hint == "" {
		hint = user.Protocol
	}
	cont := s.resolveContainer(hint, "")
	if cont == nil {
		writeDetailError(w, 400, "VPN server not found")
		return
	}
	runMust := func(args ...string) (string, bool) {
		res := s.VPN.RunVPNCmd(cont, args, 15*time.Second)
		if res == nil || res.ReturnCode != 0 {
			return "", false
		}
		return strings.TrimSpace(res.Stdout), true
	}
	privKey, ok := runMust("awg", "genkey")
	if !ok {
		writeDetailError(w, 500, "Не удалось перевыпустить конфиг на сервере")
		return
	}
	pubKey, err := s.computeWGPubKey(cont, privKey)
	if err != nil {
		writeDetailError(w, 500, "Не удалось перевыпустить конфиг на сервере")
		return
	}
	dump, ok := runMust("awg", "show", cont.Iface, "dump")
	if ok {
		for idx, line := range strings.Split(dump, "\n") {
			if idx == 0 {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) >= 4 {
				oldPub := strings.TrimSpace(parts[0])
				for _, p := range strings.Split(parts[3], ",") {
					cand, _, _ := strings.Cut(p, "/")
					if strings.TrimSpace(cand) == ip && vpn.WGKeyRe.MatchString(oldPub) {
						_, _ = runMust("awg", "set", cont.Iface, "peer", oldPub, "remove")
					}
				}
			}
		}
	}
	awgConf, ok := runMust("cat", "/opt/amnezia/awg/"+cont.Iface+".conf")
	if !ok {
		writeDetailError(w, 500, "Не удалось перевыпустить конфиг на сервере")
		return
	}
	serverPub, _ := runMust("cat", "/opt/amnezia/awg/wireguard_server_public_key.key")
	if serverPub == "" {
		if m := vpn.PrivKeyConfRe.FindStringSubmatch(awgConf); len(m) == 2 {
			serverPub, _ = s.computeWGPubKey(cont, m[1])
		}
	}
	if serverPub == "" {
		writeDetailError(w, 500, "Could not retrieve server public key")
		return
	}
	serverPSK, _ := runMust("cat", "/opt/amnezia/awg/wireguard_psk.key")
	if serverPSK != "" {
		if _, ok := runMust("awg", "set", cont.Iface, "peer", pubKey, "preshared-key", "/opt/amnezia/awg/wireguard_psk.key", "allowed-ips", ip+"/32"); !ok {
			_, _ = runMust("awg", "set", cont.Iface, "peer", pubKey, "allowed-ips", ip+"/32")
		}
	} else {
		_, _ = runMust("awg", "set", cont.Iface, "peer", pubKey, "allowed-ips", ip+"/32")
	}
	_, _ = runMust("awg-quick", "save", "/opt/amnezia/awg/"+cont.Iface+".conf")

	cleanHost := vpn.CleanHost(cont.Host, s.Cfg.SEHost)
	newConf := vpn.BuildClientConf(ip, privKey, awgConf, serverPub, cleanHost, s.Cfg.SEHost, "", serverPSK)
	_ = s.Store.SaveUserConfig(ip, newConf)
	vpn.SaveConfToFile(s.Cfg.DataDir, ip, user.Alias, newConf, cont.Alias, s.Cfg.Nodes)

	deepLink := vpn.ConfToAmneziaVPNLink(newConf, user.Alias, cont.Alias, s.Cfg.SEHost)
	det := "server=" + cont.Alias
	s.Store.LogAudit("REGENERATE_CONFIG", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"conf":    newConf,
		"link":    deepLink,
		"qr_conf": vpn.GenerateQRBase64(newConf),
		"qr_link": vpn.GenerateQRBase64(deepLink),
		"ip":      ip,
		"alias":   user.Alias,
	})
}

func (s *Server) handleSetSpeed(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	var body struct {
		Speed string `json:"speed"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || !s.Cfg.AllowedSpeeds[body.Speed] {
		writeDetailError(w, 400, "Invalid speed")
		return
	}
	u, _ := s.Store.GetUserByIP(ip)
	srv := ""
	if u != nil {
		srv = u.Protocol
	}
	s.VPN.ApplyLimit(ip, body.Speed, srv)
	_, _ = s.Store.UpdateUserField(ip, "speed_limit", body.Speed)
	s.VPN.InvalidateStatsCache()
	det := "speed=" + body.Speed + ",via=webapp"
	s.Store.LogAudit("SET_SPEED", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleBindUser(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	var body struct {
		TGID     *int64 `json:"tg_id"`
		TargetIP string `json:"target_ip"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	var targetTG int64
	if body.TGID != nil {
		targetTG = *body.TGID
	}
	if strings.TrimSpace(body.TargetIP) != "" {
		tIP, ok := s.validateIPParam(w, body.TargetIP)
		if !ok {
			return
		}
		tu, _ := s.Store.GetUserByIP(tIP)
		if tu == nil || tu.TGUserID == nil {
			writeDetailError(w, 400, "У выбранного абонента нет привязанного Telegram аккаунта")
			return
		}
		targetTG = *tu.TGUserID
		if tu.PaidUntil != "" {
			_, _ = s.Store.UpdateUserField(ip, "paid_until", tu.PaidUntil)
		}
	}
	if targetTG <= 0 {
		writeDetailError(w, 400, "Не указан TG ID или абонент для объединения")
		return
	}
	_ = s.Store.BindTGToIP(ip, targetTG)
	_ = s.Store.RemovePendingTGUser(targetTG)
	s.VPN.InvalidateStatsCache()
	det := fmt.Sprintf("tg_id=%d,via=webapp", targetTG)
	s.Store.LogAudit("BIND", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "tg_id": targetTG})
}

func (s *Server) handleUnbindUser(w http.ResponseWriter, ip string, adm *AdminPrincipal) {
	_, _ = s.Store.UpdateUserField(ip, "tg_user_id", nil)
	s.VPN.InvalidateStatsCache()
	det := "via=webapp"
	s.Store.LogAudit("UNBIND", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleRenameUser(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	var body struct {
		Alias string `json:"alias"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Alias) == "" {
		writeDetailError(w, 422, "Alias required")
		return
	}
	clean := vpn.SanitizeAlias(body.Alias)
	_, _ = s.Store.UpdateUserField(ip, "alias", clean)
	s.VPN.InvalidateStatsCache()
	det := "alias=" + clean + ",via=webapp"
	s.Store.LogAudit("RENAME", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "alias": clean})
}

func (s *Server) handleExtendUser(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	var body struct {
		Days     int    `json:"days"`
		Date     string `json:"date"`
		Lifetime bool   `json:"lifetime"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	if body.Lifetime {
		const life = "2099-12-31 23:59:59"
		_, _ = s.Store.UpdateUserField(ip, "paid_until", life)
		if u, _ := s.Store.GetUserByIP(ip); u != nil && u.TGUserID != nil {
			_ = s.Store.ClearBillingNotified(*u.TGUserID)
		}
		s.VPN.InvalidateStatsCache()
		det := "lifetime=true,via=webapp"
		s.Store.LogAudit("EXTEND", &ip, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "paid_until": life})
		return
	}
	if strings.TrimSpace(body.Date) != "" {
		t, err := time.Parse("2006-01-02", strings.TrimSpace(body.Date))
		if err != nil {
			writeDetailError(w, 400, "Invalid date format")
			return
		}
		nd := t.Format("2006-01-02") + " 23:59:59"
		_, _ = s.Store.UpdateUserField(ip, "paid_until", nd)
		if u, _ := s.Store.GetUserByIP(ip); u != nil && u.TGUserID != nil {
			_ = s.Store.ClearBillingNotified(*u.TGUserID)
		}
		s.VPN.InvalidateStatsCache()
		det := "exact_date=" + nd + ",via=webapp"
		s.Store.LogAudit("EXTEND", &ip, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "paid_until": nd})
		return
	}
	nd, _ := s.Store.ExtendPaidUntil(ip, body.Days)
	s.VPN.InvalidateStatsCache()
	det := fmt.Sprintf("days=%d,new=%s,via=webapp", body.Days, nd)
	s.Store.LogAudit("EXTEND", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "paid_until": nd})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	srv := r.URL.Query().Get("server")
	if u, _ := s.Store.GetUserByIP(ip); u != nil && srv == "" {
		srv = u.Protocol
	}
	s.VPN.DeletePeer(ip, srv)
	vpn.DeleteConfFiles(s.Cfg.DataDir, ip, srv, s.Cfg.Nodes)
	_ = s.Store.DeleteUser(ip)
	s.VPN.InvalidateStatsCache()
	det := "server=" + srv + ",via=webapp"
	s.Store.LogAudit("DELETE_PEER", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleRegisterUser(w http.ResponseWriter, r *http.Request, ip string, adm *AdminPrincipal) {
	var body struct {
		Alias string `json:"alias"`
		TGID  string `json:"tg_id"`
		Days  *int   `json:"days"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Alias) == "" {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	days := 30
	if body.Days != nil {
		days = *body.Days
	}
	cleanAlias := vpn.SanitizeAlias(body.Alias)
	_, _ = s.Store.UpdateUserField(ip, "alias", cleanAlias)
	if tgStr := strings.TrimSpace(body.TGID); tgStr != "" {
		uid, err := strconv.ParseInt(tgStr, 10, 64)
		if err != nil || uid <= 0 {
			writeDetailError(w, 400, "Invalid Telegram ID")
			return
		}
		_, _ = s.Store.UpdateUserField(ip, "tg_user_id", uid)
		_ = s.Store.RemovePendingTGUser(uid)
	}
	if days > 0 {
		_, _ = s.Store.ExtendPaidUntil(ip, days)
	}
	s.VPN.InvalidateStatsCache()
	det := fmt.Sprintf("alias=%s,days=%d", cleanAlias, days)
	s.Store.LogAudit("REGISTER", &ip, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleUsersSync(w http.ResponseWriter, _ *http.Request, adm *AdminPrincipal) {
	res := s.VPN.SyncDBWithVPNPeers()
	s.VPN.AutoApplyQoS()
	s.VPN.InvalidateStatsCache()
	det := fmt.Sprintf("added=%v,cleaned=%v", res["added"], res["cleaned"])
	s.Store.LogAudit("SYNC_PEERS", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"added":   res["added"],
		"cleaned": res["cleaned"],
		"total":   res["total_active"],
	})
}

func (s *Server) handleUsersBulk(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Action string         `json:"action"`
		IPs    []string       `json:"ips"`
		Data   map[string]any `json:"data"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.IPs) == 0 || len(body.IPs) > 200 {
		writeDetailError(w, 422, "Invalid bulk payload")
		return
	}
	success, errs := 0, 0

	if body.Action == "message" {
		txt := strings.TrimSpace(fmt.Sprint(body.Data["text"]))
		if txt == "" || len(txt) > 4000 {
			writeDetailError(w, 400, "Текст сообщения должен быть от 1 до 4000 символов")
			return
		}
		seenTG := make(map[int64]bool)
		for _, rawIP := range body.IPs {
			cip := strings.TrimSpace(strings.ReplaceAll(rawIP, "-", "."))
			if !vpn.ValidateVPNIP(cip, s.Cfg.VPNSubnet) {
				errs++
				continue
			}
			u, _ := s.Store.GetUserByIP(cip)
			if u != nil && u.TGUserID != nil && !seenTG[*u.TGUserID] {
				seenTG[*u.TGUserID] = true
				if s.Bot != nil {
					if _, err := s.Bot.SendMessage(*u.TGUserID, txt, nil); err == nil {
						success++
					} else {
						errs++
					}
				}
			} else if u == nil || u.TGUserID == nil {
				errs++
			}
		}
		det := fmt.Sprintf("to %d users,ok=%d", len(body.IPs), success)
		s.Store.LogAudit("BULK_MSG", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Успешно: %d, Ошибок: %d", success, errs)})
		return
	}

	if body.Action == "speed" {
		spd := strings.TrimSpace(fmt.Sprint(body.Data["speed"]))
		if !s.Cfg.AllowedSpeeds[spd] {
			writeDetailError(w, 400, "Invalid speed")
			return
		}
	}

	for _, rawIP := range body.IPs {
		cip := strings.TrimSpace(strings.ReplaceAll(rawIP, "-", "."))
		if !vpn.ValidateVPNIP(cip, s.Cfg.VPNSubnet) {
			errs++
			continue
		}
		switch body.Action {
		case "extend":
			days := int(floatVal(body.Data["days"]))
			if days < -9999 || days > 3650 {
				errs++
				continue
			}
			if days == 0 {
				_, _ = s.Store.UpdateUserField(cip, "paid_until", "2099-12-31 23:59:59")
				if u, _ := s.Store.GetUserByIP(cip); u != nil && u.TGUserID != nil {
					_ = s.Store.ClearBillingNotified(*u.TGUserID)
				}
			} else {
				_, _ = s.Store.ExtendPaidUntil(cip, days)
			}
			success++
		case "delete":
			srv := ""
			if u, _ := s.Store.GetUserByIP(cip); u != nil {
				srv = u.Protocol
			}
			s.VPN.DeletePeer(cip, srv)
			vpn.DeleteConfFiles(s.Cfg.DataDir, cip, srv, s.Cfg.Nodes)
			_ = s.Store.DeleteUser(cip)
			success++
		case "speed":
			spd := strings.TrimSpace(fmt.Sprint(body.Data["speed"]))
			srv := ""
			if u, _ := s.Store.GetUserByIP(cip); u != nil {
				srv = u.Protocol
			}
			_, _ = s.Store.UpdateUserField(cip, "speed_limit", spd)
			s.VPN.ApplyLimit(cip, spd, srv)
			success++
		default:
			writeDetailError(w, 422, "Unknown bulk action")
			return
		}
	}
	s.VPN.InvalidateStatsCache()
	det := fmt.Sprintf("Action '%s' on %d users (ok=%d,err=%d)", body.Action, len(body.IPs), success, errs)
	s.Store.LogAudit("BULK_ACTION", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Выполнено: %d, Ошибок: %d", success, errs)})
}

func (s *Server) handleVPNContainers(w http.ResponseWriter, _ *http.Request) {
	var out []config.NodeSpec
	for _, c := range s.Cfg.Nodes {
		if c.Name != "" {
			out = append(out, c)
		}
	}
	if out == nil {
		out = []config.NodeSpec{}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Alias       string `json:"alias"`
		ServerName  string `json:"server_name"`
		ServerAlias string `json:"server_alias"`
		Days        int    `json:"days"`
		TGID        *int64 `json:"tg_id"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Alias) == "" {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	cont := s.resolveContainer(body.ServerAlias, body.ServerName)
	if cont == nil {
		writeDetailError(w, 400, "Server not found")
		return
	}
	runMust := func(args ...string) (string, bool) {
		res := s.VPN.RunVPNCmd(cont, args, 15*time.Second)
		if res == nil || res.ReturnCode != 0 {
			return "", false
		}
		return strings.TrimSpace(res.Stdout), true
	}
	privKey, ok := runMust("awg", "genkey")
	if !ok {
		writeDetailError(w, 500, "Не удалось сгенерировать ключи на VPN-сервере")
		return
	}
	pubKey, err := s.computeWGPubKey(cont, privKey)
	if err != nil {
		writeDetailError(w, 500, "Не удалось сгенерировать ключи на VPN-сервере")
		return
	}
	used := make(map[string]bool)
	if all, err := s.Store.GetAllUsers(); err == nil {
		for ip := range all {
			used[ip] = true
		}
	}
	awgConf, ok := runMust("cat", "/opt/amnezia/awg/"+cont.Iface+".conf")
	if !ok {
		writeDetailError(w, 500, "Не удалось создать профиль на VPN-сервере")
		return
	}
	m := vpn.AddrConfRe.FindStringSubmatch(awgConf)
	if len(m) != 2 {
		writeDetailError(w, 500, "Could not find server subnet address")
		return
	}
	serverIP := m[1]
	ipParts := strings.Split(serverIP, ".")
	if len(ipParts) < 3 {
		writeDetailError(w, 500, "Invalid server IP")
		return
	}
	baseIP := strings.Join(ipParts[:3], ".")
	if dump, ok := runMust("awg", "show", cont.Iface, "dump"); ok {
		for idx, line := range strings.Split(dump, "\n") {
			if idx == 0 {
				continue
			}
			parts := strings.Split(line, "\t")
			if len(parts) >= 4 {
				for _, ipStr := range strings.Split(parts[3], ",") {
					cand, _, _ := strings.Cut(ipStr, "/")
					cand = strings.TrimSpace(cand)
					if cand != "" && cand != "(none)" {
						used[cand] = true
					}
				}
			}
		}
	}
	var newIP string
	for i := 2; i < 254; i++ {
		cand := fmt.Sprintf("%s.%d", baseIP, i)
		if cand != serverIP && !used[cand] {
			newIP = cand
			break
		}
	}
	if newIP == "" {
		writeDetailError(w, 500, "No free IPs in subnet")
		return
	}
	serverPSK, _ := runMust("cat", "/opt/amnezia/awg/wireguard_psk.key")
	if serverPSK != "" {
		if _, ok := runMust("awg", "set", cont.Iface, "peer", pubKey, "preshared-key", "/opt/amnezia/awg/wireguard_psk.key", "allowed-ips", newIP+"/32"); !ok {
			_, _ = runMust("awg", "set", cont.Iface, "peer", pubKey, "allowed-ips", newIP+"/32")
		}
	} else {
		_, _ = runMust("awg", "set", cont.Iface, "peer", pubKey, "allowed-ips", newIP+"/32")
	}
	_, _ = runMust("awg-quick", "save", "/opt/amnezia/awg/"+cont.Iface+".conf")
	serverPub, _ := runMust("cat", "/opt/amnezia/awg/wireguard_server_public_key.key")
	if serverPub == "" {
		if pm := vpn.PrivKeyConfRe.FindStringSubmatch(awgConf); len(pm) == 2 {
			serverPub, _ = s.computeWGPubKey(cont, pm[1])
		}
	}
	if serverPub == "" {
		writeDetailError(w, 500, "Could not retrieve server public key")
		return
	}

	rawAlias := vpn.SanitizeAlias(body.Alias)
	userAlias := rawAlias
	if userAlias == "Без имени" {
		octs := strings.Split(newIP, ".")
		userAlias = "Абонент " + octs[len(octs)-1]
	}
	srvAlias := cont.Alias
	if srvAlias == "" {
		srvAlias = body.ServerAlias
	}
	_, _ = s.Store.UpdateUserField(newIP, "alias", userAlias)
	_, _ = s.Store.UpdateUserField(newIP, "protocol", srvAlias)
	_, _ = s.Store.UpdateUserField(newIP, "speed_limit", "max")
	if body.TGID != nil && *body.TGID > 0 {
		_ = s.Store.BindTGToIP(newIP, *body.TGID)
		_ = s.Store.RemovePendingTGUser(*body.TGID)
	}
	if body.Days > 0 {
		_, _ = s.Store.ExtendPaidUntil(newIP, body.Days)
	}

	cleanHost := vpn.CleanHost(cont.Host, s.Cfg.SEHost)
	confText := vpn.BuildClientConf(newIP, privKey, awgConf, serverPub, cleanHost, s.Cfg.SEHost, "", serverPSK)
	_ = s.Store.SaveUserConfig(newIP, confText)
	vpn.SaveConfToFile(s.Cfg.DataDir, newIP, userAlias, confText, srvAlias, s.Cfg.Nodes)
	s.VPN.InvalidateStatsCache()

	deepLink := vpn.ConfToAmneziaVPNLink(confText, userAlias, srvAlias, s.Cfg.SEHost)
	det := fmt.Sprintf("alias=%s,server=%s,days=%d", userAlias, srvAlias, body.Days)
	s.Store.LogAudit("CREATE_USER", &newIP, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{
		"ok":      true,
		"link":    deepLink,
		"conf":    confText,
		"qr_conf": vpn.GenerateQRBase64(confText),
		"qr_link": vpn.GenerateQRBase64(deepLink),
		"ip":      newIP,
		"alias":   userAlias,
		"server":  srvAlias,
	})
}

func (s *Server) handleWaitingRoom(w http.ResponseWriter, _ *http.Request) {
	tgPending, _ := s.Store.GetPendingTGUsers()
	stats := s.VPN.GetVPNStats(false)
	peerPending := []map[string]any{}
	for _, u := range stats {
		if u.DBAlias == "Новый пользователь" {
			peerPending = append(peerPending, map[string]any{
				"ip":           u.IP,
				"server":       u.ServerAlias,
				"endpoint":     u.Endpoint,
				"handshake_ts": u.HandshakeTS,
				"total_bytes":  u.TotalBytes,
				"downloaded":   u.Downloaded,
				"uploaded":     u.Uploaded,
				"online_emoji": u.OnlineEmoji,
			})
		}
	}
	writeJSON(w, 200, map[string]any{
		"tg_pending":   tgPending,
		"peer_pending": peerPending,
	})
}

// --- Settings, CSV Export, Backup, Audit ---

var intSettingsRanges = map[string][2]int{
	"anomaly_cpu_threshold": {1, 100},
	"anomaly_ram_threshold": {1, 100},
	"billing_warn_days":     {0, 30},
	"billing_critical_days": {0, 14},
}

var strSettingsMaxLen = map[string]int{
	"payment_bank":    100,
	"payment_details": 200,
	"payment_amount":  100,
}

func csvSafe(v string) string {
	txt := strings.ReplaceAll(v, "\r\n", " ")
	txt = strings.ReplaceAll(txt, "\n", " ")
	txt = strings.ReplaceAll(txt, "\r", " ")
	if txt != "" {
		switch txt[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + txt
		}
	}
	return txt
}

func (s *Server) paymentBank() string {
	return s.Store.GetSetting("payment_bank", s.Cfg.DefaultPaymentBank)
}

func (s *Server) paymentDetails() string {
	return s.Store.GetSetting("payment_details", s.Cfg.DefaultPaymentDetails)
}

func (s *Server) paymentAmount() string {
	return s.Store.GetSetting("payment_amount", s.Cfg.DefaultPaymentAmount)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"anomaly_cpu_threshold": s.Store.GetSetting("anomaly_cpu_threshold", strconv.Itoa(s.Cfg.AnomalyCPUThreshold)),
		"anomaly_ram_threshold": s.Store.GetSetting("anomaly_ram_threshold", strconv.Itoa(s.Cfg.AnomalyRAMThreshold)),
		"billing_warn_days":     s.Store.GetSetting("billing_warn_days", strconv.Itoa(s.Cfg.BillingWarnDays)),
		"billing_critical_days": s.Store.GetSetting("billing_critical_days", strconv.Itoa(s.Cfg.BillingCriticalDays)),
		"payment_bank":          s.paymentBank(),
		"payment_details":       s.paymentDetails(),
		"payment_amount":        s.paymentAmount(),
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var data map[string]any
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		writeDetailError(w, 400, "Некорректный JSON")
		return
	}
	if len(data) == 0 {
		writeDetailError(w, 400, "Пустые данные настроек")
		return
	}
	var unknown []string
	for k := range data {
		_, okInt := intSettingsRanges[k]
		_, okStr := strSettingsMaxLen[k]
		if !okInt && !okStr {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		if len(unknown) > 5 {
			unknown = unknown[:5]
		}
		writeDetailError(w, 400, "Недопустимые параметры настроек: "+strings.Join(unknown, ", "))
		return
	}

	validated := make(map[string]string, len(data))
	var keys []string
	for k, rawVal := range data {
		if rng, ok := intSettingsRanges[k]; ok {
			var numStr string
			switch v := rawVal.(type) {
			case float64:
				if v != math.Trunc(v) {
					writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
					return
				}
				numStr = strconv.FormatInt(int64(v), 10)
			case string:
				numStr = strings.TrimSpace(v)
			default:
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
				return
			}
			num, err := strconv.Atoi(numStr)
			if err != nil {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
				return
			}
			if num < rng[0] || num > rng[1] {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть в диапазоне %d..%d", k, rng[0], rng[1]))
				return
			}
			validated[k] = strconv.Itoa(num)
			keys = append(keys, k)
		} else if maxLen, ok := strSettingsMaxLen[k]; ok {
			txt := ""
			if rawVal != nil {
				txt = strings.TrimSpace(fmt.Sprint(rawVal))
			}
			if len([]rune(txt)) > maxLen {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s длиннее %d символов", k, maxLen))
				return
			}
			validated[k] = txt
			keys = append(keys, k)
		}
	}
	for k, v := range validated {
		_ = s.Store.SetSetting(k, v)
	}
	sort.Strings(keys)
	det := "keys=" + strings.Join(keys, ",")
	s.Store.LogAudit("SETTINGS_UPDATE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": "Настройки сохранены"})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, _ *http.Request, adm *AdminPrincipal) {
	stats := s.VPN.GetVPNStats(false)
	users, _ := s.Store.GetAllUsers()

	var buf bytes.Buffer
	buf.WriteString("\ufeff")
	cw := csv.NewWriter(&buf)
	cw.Comma = ';'
	_ = cw.Write([]string{"IP", "Alias", "Server", "TG_ID", "Paid_Until", "Downloaded", "Uploaded"})

	seen := make(map[string]bool)
	for _, st := range stats {
		seen[st.IP] = true
		du := users[st.IP]
		tg := ""
		if du.TGUserID != nil {
			tg = strconv.FormatInt(*du.TGUserID, 10)
		}
		_ = cw.Write([]string{
			csvSafe(st.IP),
			csvSafe(du.Alias),
			csvSafe(st.ServerAlias),
			csvSafe(tg),
			csvSafe(du.PaidUntil),
			csvSafe(st.Downloaded),
			csvSafe(st.Uploaded),
		})
	}
	for ip, du := range users {
		if seen[ip] {
			continue
		}
		tg := ""
		if du.TGUserID != nil {
			tg = strconv.FormatInt(*du.TGUserID, 10)
		}
		_ = cw.Write([]string{
			csvSafe(ip),
			csvSafe(du.Alias),
			csvSafe(du.Protocol),
			csvSafe(tg),
			csvSafe(du.PaidUntil),
			"0 Б",
			"0 Б",
		})
	}
	cw.Flush()
	det := fmt.Sprintf("rows=%d", len(seen))
	s.Store.LogAudit("EXPORT_CSV", nil, &det, &adm.ID)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=users.csv")
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportBackup(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	det := "database.db downloaded"
	s.Store.LogAudit("BACKUP", nil, &det, &adm.ID)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=database_%d.db", time.Now().Unix()))
	http.ServeFile(w, r, s.Cfg.DBFile)
}

var auditIcons = map[string]string{
	"SET_SPEED": "⚡", "EXTEND": "📅", "DELETE_PEER": "🗑",
	"BIND": "🔗", "UNBIND": "🔓", "RENAME": "✏️",
	"CREATE_USER": "➕", "REGENERATE_CONFIG": "🔄", "REGISTER": "📝",
	"SYNC_PEERS": "🔄", "BULK_ACTION": "📦", "BULK_MSG": "✉️",
	"TICKET_REPLY": "💬", "TICKET_CLOSE": "✅", "TICKET_DELETE": "🗑",
	"CLIENT_RENAME": "📱", "CHECK_SENT": "🧾",
	"SUPPORT_TICKET_OPEN": "🎟", "SUPPORT_TICKET_CLOSE": "✅",
	"BROADCAST": "📢", "BACKUP": "💾", "EXPORT_CSV": "📊",
	"SETTINGS_UPDATE": "⚙️", "WEBHOOK_SETUP": "🌐",
	"AUTH_LOGIN": "🔐", "AUTH_LOGOUT": "🚪", "AUTH_RATE_LIMIT": "🛡️",
	"BOT_START": "🚀", "BOT_SHUTDOWN": "🛑", "AUTO_PUNISH": "🚨",
}

var auditNames = map[string]string{
	"SET_SPEED": "Скорость", "EXTEND": "Продление",
	"DELETE_PEER": "Удаление", "BIND": "Привязка TG",
	"UNBIND": "Отвязка TG", "RENAME": "Переим.",
	"CREATE_USER": "Создание", "REGENERATE_CONFIG": "Перевыпуск",
	"REGISTER": "Регистрация", "SYNC_PEERS": "Синхр.",
	"BULK_ACTION": "Массовое", "BULK_MSG": "Рассылка группе",
	"TICKET_REPLY": "Ответ тикету", "TICKET_CLOSE": "Закр. тикета",
	"TICKET_DELETE": "Удал. тикета",
	"CLIENT_RENAME": "Переим. клиентом", "CHECK_SENT": "Чек оплаты",
	"SUPPORT_TICKET_OPEN": "Новый тикет", "SUPPORT_TICKET_CLOSE": "Закр. тикета",
	"BROADCAST": "Рассылка", "BACKUP": "Бэкап", "EXPORT_CSV": "Экспорт CSV",
	"SETTINGS_UPDATE": "Настройки", "WEBHOOK_SETUP": "Webhook",
	"AUTH_LOGIN": "Вход в CRM", "AUTH_LOGOUT": "Выход", "AUTH_RATE_LIMIT": "Блок входа",
	"BOT_START": "Запуск", "BOT_SHUTDOWN": "Стоп", "AUTO_PUNISH": "Авто-карцер",
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	flt := strings.TrimSpace(r.URL.Query().Get("flt"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 80
	}
	if limit > 200 {
		limit = 200
	}
	rows, _ := s.Store.GetAuditLog(limit)
	result := []map[string]any{}
	for _, row := range rows {
		if flt != "" && flt != "all" {
			if flt == "AUTH" {
				if !strings.HasPrefix(row.Action, "AUTH_") {
					continue
				}
			} else if row.Action != flt {
				continue
			}
		}
		name := auditNames[row.Action]
		if name == "" {
			name = row.Action
		}
		icon := auditIcons[row.Action]
		if icon == "" {
			icon = "🔹"
		}
		admStr := ""
		var admVal any
		if row.AdminID != nil {
			admVal = *row.AdminID
			admStr = strconv.FormatInt(*row.AdminID, 10)
		}
		if q != "" {
			hay := strings.ToLower(fmt.Sprintf("%s %s %s %s %s", row.Action, name, row.TargetIP, row.Details, admStr))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		ts := row.Timestamp
		if len(ts) > 16 {
			ts = ts[:16]
		}
		result = append(result, map[string]any{
			"ts":       ts,
			"action":   row.Action,
			"icon":     icon,
			"name":     name,
			"ip":       row.TargetIP,
			"details":  row.Details,
			"admin_id": admVal,
		})
		if len(result) >= 60 {
			break
		}
	}
	writeJSON(w, 200, result)
}

// --- Tickets & Broadcast ---

func (s *Server) handleGetTickets(w http.ResponseWriter, r *http.Request) {
	st := r.URL.Query().Get("status")
	if st != "" && st != "open" && st != "closed" {
		writeDetailError(w, 400, "Invalid ticket status")
		return
	}
	list, _ := s.Store.GetTickets(st)
	writeJSON(w, 200, list)
}

func (s *Server) dispatchTicketRoute(w http.ResponseWriter, r *http.Request, path string, adm *AdminPrincipal) {
	parts := strings.Split(strings.TrimPrefix(path, "/api/ticket/"), "/")
	if len(parts) != 2 || r.Method != http.MethodPost {
		writeDetailError(w, 404, "Not Found")
		return
	}
	tid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		writeDetailError(w, 400, "Invalid ticket id")
		return
	}
	ticket, _ := s.Store.GetTicket(tid)
	if ticket == nil {
		writeDetailError(w, 404, "Ticket not found")
		return
	}

	switch parts[1] {
	case "reply":
		var body struct {
			Text string `json:"text"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Text) == "" || len(body.Text) > 4000 {
			writeDetailError(w, 400, "Empty reply text")
			return
		}
		txt := strings.TrimSpace(body.Text)
		delivered := false
		if ticket.TGUserID != nil && s.Bot != nil {
			safeText := html.EscapeString(txt)
			if _, serr := s.Bot.SendMessage(*ticket.TGUserID, "📩 <b>Ответ службы поддержки:</b>\n\n"+safeText, &tgapi.SendOptions{ParseMode: "HTML"}); serr == nil {
				delivered = true
			}
		}
		_ = s.Store.ReplyTicket(tid, txt)
		det := fmt.Sprintf("ticket_id=%d,delivered=%v", tid, delivered)
		s.Store.LogAudit("TICKET_REPLY", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "delivered": delivered})
	case "close":
		if ticket.TGUserID != nil && s.Bot != nil {
			_, _ = s.Bot.SendMessage(*ticket.TGUserID, "🎟️ Ваш тикет был закрыт администратором. Спасибо за обращение!", &tgapi.SendOptions{ParseMode: "HTML"})
		}
		_ = s.Store.CloseTicket(tid)
		det := fmt.Sprintf("ticket_id=%d", tid)
		s.Store.LogAudit("TICKET_CLOSE", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "delete":
		_ = s.Store.DeleteTicket(tid)
		det := fmt.Sprintf("ticket_id=%d", tid)
		s.Store.LogAudit("TICKET_DELETE", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeDetailError(w, 404, "Not Found")
	}
}

func (s *Server) handleBroadcast(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Text string `json:"text"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Text) == "" || len(body.Text) > 4000 {
		writeDetailError(w, 400, "Текст рассылки не может быть пустым")
		return
	}
	txt := strings.TrimSpace(body.Text)
	users, _ := s.Store.GetAllUsers()
	tgSet := make(map[int64]bool)
	for _, u := range users {
		if u.TGUserID != nil {
			tgSet[*u.TGUserID] = true
		}
	}
	var recipients []int64
	for id := range tgSet {
		recipients = append(recipients, id)
	}
	if s.Bot != nil {
		go func() {
			for _, id := range recipients {
				_, _ = s.Bot.SendMessage(id, txt, nil)
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	det := fmt.Sprintf("recipients=%d", len(recipients))
	s.Store.LogAudit("BROADCAST", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Рассылка запущена для %d пользователей", len(recipients))})
}

// --- Client Mini App handlers ---

const maxReceiptBytes = 10 * 1024 * 1024

var allowedReceiptTypes = map[string]bool{
	"image/jpeg":      true,
	"image/jpg":       true,
	"image/png":       true,
	"image/webp":      true,
	"image/heic":      true,
	"application/pdf": true,
}

func detectReceiptSignature(raw []byte) string {
	if bytes.HasPrefix(raw, []byte("%PDF-")) {
		return "pdf"
	}
	if bytes.HasPrefix(raw, []byte{0xff, 0xd8, 0xff}) {
		return "image"
	}
	if bytes.HasPrefix(raw, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image"
	}
	if len(raw) >= 6 && (string(raw[:6]) == "GIF87a" || string(raw[:6]) == "GIF89a") {
		return "image"
	}
	if len(raw) >= 12 && string(raw[:4]) == "RIFF" && string(raw[8:12]) == "WEBP" {
		return "image"
	}
	if len(raw) >= 12 && string(raw[4:8]) == "ftyp" {
		switch string(raw[8:12]) {
		case "heic", "heix", "hevc", "mif1", "msf1":
			return "image"
		}
	}
	return ""
}

func clientDisplayName(c *ClientPrincipal) (string, string) {
	full := strings.TrimSpace(strings.TrimSpace(c.FirstName) + " " + strings.TrimSpace(c.LastName))
	if full == "" {
		full = "Клиент"
	}
	uname := fmt.Sprintf("ID:%d", c.ID)
	if c.Username != "" {
		uname = "@" + c.Username
	}
	return full, uname
}

func buildSubscriptionInfo(devices []db.UserRecord) map[string]any {
	if len(devices) == 0 {
		return map[string]any{
			"status":       "unbound",
			"label":        "Не привязан",
			"paid_until":   "",
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": false,
		}
	}
	paid := devices[0].PaidUntil
	anyPunished := false
	for _, d := range devices {
		if d.SpeedLimit == "punish" {
			anyPunished = true
			break
		}
	}
	if paid == "" {
		return map[string]any{
			"status":       "unknown",
			"label":        "Срок не задан",
			"paid_until":   "",
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": anyPunished,
		}
	}
	exp, err := db.ParsePaidUntil(paid)
	if err != nil {
		return map[string]any{
			"status":       "unknown",
			"label":        "Ошибка даты",
			"paid_until":   paid,
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": anyPunished,
		}
	}
	if exp.Year() >= 2099 {
		return map[string]any{
			"status":       "lifetime",
			"label":        "Бессрочно",
			"paid_until":   "∞",
			"days_left":    9999,
			"progress_pct": 100,
			"any_punished": anyPunished,
		}
	}
	daysLeft := pyFloorDays(time.Until(exp))
	var status, label string
	switch {
	case anyPunished:
		status, label = "punished", "Ограничен"
	case daysLeft > 3:
		status, label = "active", "Активна"
	case daysLeft >= 0:
		status, label = "expiring", "Скоро истекает"
	default:
		status, label = "expired", "Просрочена"
	}
	clamped := daysLeft
	if clamped < 0 {
		clamped = 0
	}
	pct := int((float64(clamped) / 30.0) * 100.0)
	if pct > 100 {
		pct = 100
	}
	return map[string]any{
		"status":       status,
		"label":        label,
		"paid_until":   exp.Format("02.01.2006"),
		"days_left":    daysLeft,
		"progress_pct": pct,
		"any_punished": anyPunished,
	}
}

func (s *Server) handleClientProfile(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	fullName, uname := clientDisplayName(cli)
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	if len(devices) == 0 {
		uSave := ""
		if strings.HasPrefix(uname, "@") {
			uSave = uname
		}
		_ = s.Store.AddPendingTGUser(cli.ID, fullName, uSave)
	}
	stats := s.VPN.GetVPNStats(false)
	byIP := make(map[string]vpn.PeerStat, len(stats))
	for _, st := range stats {
		byIP[st.IP] = st
	}

	items := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		st, hasStat := byIP[d.IPAddress]
		connState := "never"
		lastSeen := "Никогда"
		dl := "0 Б"
		ul := "0 Б"
		if hasStat {
			lastSeen = st.LastSeen
			dl = st.Downloaded
			ul = st.Uploaded
			switch st.OnlineEmoji {
			case "🟢":
				connState = "online"
			case "🟡":
				connState = "recent"
			case "🔴":
				connState = "offline"
			}
		}
		octs := strings.Split(d.IPAddress, ".")
		num := octs[len(octs)-1]
		name := d.ClientAlias
		if name == "" {
			name = "Конфигурация #" + num
		}
		loc := strings.TrimSpace(d.Protocol)
		if loc == "" && hasStat {
			loc = strings.TrimSpace(st.ServerAlias)
		}
		if loc == "" {
			loc = "🌐 VPN Node"
		}
		spd := d.SpeedLimit
		if spd == "" {
			spd = "max"
		}
		spdLbl := spd + " Мбит/с"
		if spd == "max" {
			spdLbl = "Без лимита"
		} else if spd == "punish" {
			spdLbl = "Ограничена"
		}
		items = append(items, map[string]any{
			"id":          d.IPAddress,
			"num":         num,
			"name":        name,
			"location":    loc,
			"conn_state":  connState,
			"last_seen":   lastSeen,
			"downloaded":  dl,
			"uploaded":    ul,
			"speed_label": spdLbl,
			"punished":    spd == "punish",
		})
	}

	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"project_name": s.Cfg.ProjectName,
		"user": map[string]any{
			"id":       cli.ID,
			"name":     fullName,
			"username": uname,
		},
		"subscription": buildSubscriptionInfo(devices),
		"devices":      items,
		"payment": map[string]any{
			"bank":    s.paymentBank(),
			"details": s.paymentDetails(),
			"amount":  s.paymentAmount(),
		},
	})
}

func (s *Server) handleClientRenameDevice(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	var body struct {
		IP    string `json:"ip"`
		Alias string `json:"alias"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Alias) == "" {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	cleanIP := strings.TrimSpace(body.IP)
	if !vpn.ValidateVPNIP(cleanIP, s.Cfg.VPNSubnet) {
		writeDetailError(w, 400, "Некорректный IP устройства")
		return
	}
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	owned := false
	for _, d := range devices {
		if d.IPAddress == cleanIP {
			owned = true
			break
		}
	}
	if !owned {
		writeDetailError(w, 403, "Устройство не принадлежит вашему аккаунту")
		return
	}
	cleanName := vpn.SanitizeAlias(body.Alias)
	_, _ = s.Store.UpdateUserField(cleanIP, "client_alias", cleanName)
	s.VPN.InvalidateStatsCache()
	det := "new_client_alias=" + cleanName + ",via=webapp"
	s.Store.LogAudit("CLIENT_RENAME", &cleanIP, &det, &cli.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "name": cleanName})
}

func (s *Server) handleClientUploadReceipt(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	if len(devices) == 0 {
		writeDetailError(w, 400, "Ваш профиль ещё не привязан администратором")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReceiptBytes+65536)
	if err := r.ParseMultipartForm(maxReceiptBytes + 65536); err != nil {
		writeDetailError(w, 400, "Файл слишком большой (максимум 10 МБ)")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeDetailError(w, 400, "Файл не найден")
		return
	}
	defer file.Close()

	ctype := strings.ToLower(strings.TrimSpace(hdr.Header.Get("Content-Type")))
	if ctype != "" && !allowedReceiptTypes[ctype] && !strings.HasPrefix(ctype, "image/") {
		writeDetailError(w, 400, "Загрузите фото, скриншот или PDF-файл чека")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxReceiptBytes+1))
	if err != nil || len(raw) == 0 {
		writeDetailError(w, 400, "Файл пустой")
		return
	}
	if len(raw) > maxReceiptBytes {
		writeDetailError(w, 400, "Файл слишком большой (максимум 10 МБ)")
		return
	}
	sigKind := detectReceiptSignature(raw)
	if sigKind == "" {
		writeDetailError(w, 400, "Недопустимый формат файла. Загрузите PNG, JPEG, WEBP, HEIC или PDF")
		return
	}

	fullName, uname := clientDisplayName(cli)
	sub := buildSubscriptionInfo(devices)
	expStr := fmt.Sprint(sub["paid_until"])
	if expStr == "" {
		expStr = "—"
	}
	caption := fmt.Sprintf(
		"🧾 <b>Новый чек на оплату</b> (Mini App)\n\n👤 %s (%s)\n🆔 TG ID: <code>%d</code>\n📱 Устройств: <b>%d</b>\n📅 Текущий срок: <code>%s</code>",
		html.EscapeString(fullName), html.EscapeString(uname), cli.ID, len(devices), html.EscapeString(expStr),
	)
	markup := tgapi.InlineKeyboardMarkup{
		InlineKeyboard: [][]tgapi.InlineKeyboardButton{
			{{Text: "✅ Подтвердить +1 месяц", CallbackData: fmt.Sprintf("pay_ok|%d|30", cli.ID)}},
			{{Text: "✅ Подтвердить +3 месяца", CallbackData: fmt.Sprintf("pay_ok|%d|90", cli.ID)}},
			{{Text: "❌ Отклонить", CallbackData: fmt.Sprintf("pay_no|%d", cli.ID)}},
		},
	}
	fname := hdr.Filename
	if fname == "" {
		if sigKind == "pdf" {
			fname = "receipt.pdf"
		} else {
			fname = "receipt.jpg"
		}
	}
	if s.Bot != nil {
		var serr error
		if sigKind == "pdf" {
			serr = s.Bot.SendDocumentBytes(s.Cfg.AdminID, fname, raw, caption, "HTML", markup)
		} else {
			serr = s.Bot.SendPhotoBytes(s.Cfg.AdminID, fname, raw, caption, "HTML", markup)
		}
		if serr != nil {
			writeDetailError(w, 500, "Не удалось отправить чек администратору")
			return
		}
	}
	det := fmt.Sprintf("tg_id=%d,devices=%d,via=webapp", cli.ID, len(devices))
	s.Store.LogAudit("CHECK_SENT", nil, &det, nil)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": "Чек отправлен администратору на проверку"})
}

func (s *Server) handleClientGetTickets(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	all, _ := s.Store.GetTickets("")
	result := []map[string]any{}
	for _, t := range all {
		if t.TGUserID != nil && *t.TGUserID == cli.ID {
			var msgs any
			if json.Unmarshal([]byte(t.Messages), &msgs) != nil {
				msgs = []map[string]any{{"sender": "user", "text": t.Messages, "time": t.CreatedAt}}
			}
			result = append(result, map[string]any{
				"id":         t.ID,
				"status":     t.Status,
				"created_at": t.CreatedAt,
				"messages":   msgs,
			})
			if len(result) >= 5 {
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tickets": result})
}

func (s *Server) handleClientSendTicket(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	var body struct {
		Text string `json:"text"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeDetailError(w, 400, "Введите текст сообщения")
		return
	}
	txt := strings.TrimSpace(body.Text)
	if txt == "" {
		writeDetailError(w, 400, "Введите текст сообщения")
		return
	}
	if len([]rune(txt)) > 2000 {
		writeDetailError(w, 400, "Сообщение слишком длинное (макс. 2000 символов)")
		return
	}
	fullName, uname := clientDisplayName(cli)
	aliasLbl := fullName
	if strings.HasPrefix(uname, "@") {
		aliasLbl = uname
	}
	openBefore := false
	if openList, err := s.Store.GetTickets("open"); err == nil {
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == cli.ID {
				openBefore = true
				break
			}
		}
	}
	tid, err := s.Store.CreateTicket(cli.ID, aliasLbl, txt)
	if err != nil {
		writeDetailError(w, 500, "Ошибка создания тикета")
		return
	}
	if s.Bot != nil {
		markup := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "❌ Закрыть", CallbackData: fmt.Sprintf("admin_close_ticket|%d", cli.ID)}},
				{{Text: "💬 Ответить (Telegram)", CallbackData: fmt.Sprintf("admin_reply_ticket|%d", cli.ID)}},
			},
		}
		msg := fmt.Sprintf("🎟 <b>Тикет #%d | %s</b> (<code>%d</code>)\n\n💬 %s",
			tid, html.EscapeString(aliasLbl), cli.ID, html.EscapeString(txt))
		_, _ = s.Bot.SendMessage(s.Cfg.AdminID, msg, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: markup})
	}
	if !openBefore {
		det := fmt.Sprintf("tg_id=%d,via=webapp", cli.ID)
		s.Store.LogAudit("SUPPORT_TICKET_OPEN", nil, &det, nil)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "ticket_id": tid})
}

func (s *Server) handleClientCloseTicket(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	openList, _ := s.Store.GetTickets("open")
	closed := false
	for _, t := range openList {
		if t.TGUserID != nil && *t.TGUserID == cli.ID {
			_ = s.Store.CloseTicket(t.ID)
			closed = true
		}
	}
	if !closed {
		writeJSON(w, 200, map[string]any{"ok": true, "closed": false})
		return
	}
	if s.Bot != nil {
		_, _ = s.Bot.SendMessage(s.Cfg.AdminID, fmt.Sprintf("✅ <b>Тикет закрыт клиентом</b> (ID: <code>%d</code>, Mini App).", cli.ID), &tgapi.SendOptions{ParseMode: "HTML"})
	}
	det := fmt.Sprintf("tg_id=%d,closed_by=client,via=webapp", cli.ID)
	s.Store.LogAudit("SUPPORT_TICKET_CLOSE", nil, &det, nil)
	writeJSON(w, 200, map[string]any{"ok": true, "closed": true})
}
