package webapp

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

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
