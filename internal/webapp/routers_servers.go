package webapp

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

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
		case "logs":
			s.handleServerLogs(w, r, side)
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
	now := time.Now()
	if len(s.cooldownTS) > 64 {
		for k, ts := range s.cooldownTS {
			if now.Sub(ts) >= 5*time.Minute {
				delete(s.cooldownTS, k)
			}
		}
	}
	if last, ok := s.cooldownTS[key]; ok && now.Sub(last) < 30*time.Second {
		return false
	}
	s.cooldownTS[key] = now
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
