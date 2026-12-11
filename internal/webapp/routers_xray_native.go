package webapp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

func (s *Server) xrayPublicHost() string {
	if h := strings.TrimSpace(s.Store.GetSetting("xray_public_host", "")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("XRAY_PUBLIC_HOST")); h != "" {
		return h
	}
	if h := strings.TrimSpace(s.Cfg.SEHost); h != "" && h != "local" {
		return h
	}
	return "your-server-ip"
}

func (s *Server) subBaseURL(r *http.Request) string {
	if wh := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/"); wh != "" {
		return wh
	}
	scheme := "http"
	if IsHTTPSRequest(r) {
		scheme = "https"
	}
	if r != nil && r.Host != "" {
		return scheme + "://" + r.Host
	}
	return ""
}

func (s *Server) handleNativeXrayOverview(w http.ResponseWriter, r *http.Request) {
	inbounds, _ := s.Store.ListXrayInbounds()
	clients, _ := s.Store.ListXrayClients(0)
	pubHost := s.xrayPublicHost()
	subBase := s.subBaseURL(r)

	ibByID := map[int64]db.XrayInbound{}
	for _, ib := range inbounds {
		ibByID[ib.ID] = ib
	}

	now := time.Now()
	enrichedClients := make([]map[string]any, 0, len(clients))
	for _, c := range clients {
		ib := ibByID[c.InboundID]
		shareURI := ""
		if ib.ID > 0 {
			shareURI = vpn.BuildInboundShareURI(ib, c, pubHost)
		}
		subURL := ""
		if subBase != "" && c.SubToken != "" {
			subURL = subBase + "/sub/" + c.SubToken
		}
		enrichedClients = append(enrichedClients, map[string]any{
			"uuid":       c.UUID,
			"inbound_id": c.InboundID,
			"email":      c.Email,
			"alias":      c.Alias,
			"sub_token":  c.SubToken,
			"sub_url":    subURL,
			"share_uri":  shareURI,
			"flow":       c.Flow,
			"limit_gb":   c.LimitGB,
			"paid_until": c.PaidUntil,
			"up_bytes":   c.UpBytes,
			"down_bytes": c.DownBytes,
			"enabled":    c.Enabled,
			"active":     vpn.IsXrayClientActive(c, now),
			"created_at": c.CreatedAt,
		})
	}

	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"core":        s.VPN.NativeXrayStatus(),
		"public_host": pubHost,
		"inbounds":    inbounds,
		"clients":     enrichedClients,
	})
}

func (s *Server) handleNativeXrayKeygen(w http.ResponseWriter, _ *http.Request) {
	priv, pub, sid, err := vpn.GenerateRealityKeypair()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
	})
}

func (s *Server) handleNativeXraySaveInbound(w http.ResponseWriter, r *http.Request, explicitID int64, adm *AdminPrincipal) {
	var body db.XrayInbound
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeDetailError(w, 422, "Invalid inbound payload")
		return
	}
	if explicitID > 0 {
		body.ID = explicitID
	}
	body.Remark = strings.TrimSpace(body.Remark)
	if body.Remark == "" {
		writeDetailError(w, 422, "Укажите название инбаунда")
		return
	}
	if body.Port < 1024 || body.Port > 65535 {
		writeDetailError(w, 422, "Порт должен быть в диапазоне 1024–65535")
		return
	}
	if body.Protocol == "" {
		body.Protocol = "vless"
	}
	if body.Protocol != "vless" && body.Protocol != "trojan" && body.Protocol != "vmess" {
		writeDetailError(w, 422, "Поддерживаются протоколы: vless, trojan, vmess")
		return
	}
	if body.Network == "" {
		body.Network = "tcp"
	}
	if body.Security == "" {
		body.Security = "reality"
	}
	if body.Tag == "" {
		body.Tag = fmt.Sprintf("inb-%s-%d", body.Protocol, body.Port)
	}
	if body.Security == "reality" {
		if body.SNI == "" {
			body.SNI = "www.google.com"
		}
		if body.Dest == "" {
			body.Dest = body.SNI + ":443"
		}
		if body.PrivateKey == "" || body.PublicKey == "" {
			priv, pub, sid, err := vpn.GenerateRealityKeypair()
			if err == nil {
				body.PrivateKey = priv
				body.PublicKey = pub
				if body.ShortIDs == "" {
					body.ShortIDs = sid
				}
			}
		}
	}
	if r.Method == http.MethodPost {
		body.Enabled = true
		body.Sniffing = true
	}
	if err := s.Store.SaveXrayInbound(&body); err != nil {
		writeDetailError(w, 500, "Ошибка сохранения инбаунда: "+err.Error())
		return
	}
	applyMsg, applyErr := s.VPN.ApplyNativeXrayConfig()
	det := fmt.Sprintf("id=%d,tag=%s,port=%d,proto=%s", body.ID, body.Tag, body.Port, body.Protocol)
	s.Store.LogAudit("XRAY_INBOUND_SAVE", nil, &det, &adm.ID)
	resp := map[string]any{"ok": true, "inbound": body, "apply_msg": applyMsg}
	if applyErr != nil {
		resp["apply_error"] = applyErr.Error()
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleNativeXrayToggleInbound(w http.ResponseWriter, id int64, adm *AdminPrincipal) {
	enabled, err := s.Store.ToggleXrayInbound(id)
	if err != nil {
		writeDetailError(w, 404, err.Error())
		return
	}
	applyMsg, applyErr := s.VPN.ApplyNativeXrayConfig()
	det := fmt.Sprintf("id=%d,enabled=%v", id, enabled)
	s.Store.LogAudit("XRAY_INBOUND_TOGGLE", nil, &det, &adm.ID)
	resp := map[string]any{"ok": true, "enabled": enabled, "apply_msg": applyMsg}
	if applyErr != nil {
		resp["apply_error"] = applyErr.Error()
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleNativeXrayDeleteInbound(w http.ResponseWriter, id int64, adm *AdminPrincipal) {
	if err := s.Store.DeleteXrayInbound(id); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	applyMsg, _ := s.VPN.ApplyNativeXrayConfig()
	det := fmt.Sprintf("id=%d", id)
	s.Store.LogAudit("XRAY_INBOUND_DELETE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "apply_msg": applyMsg})
}

func (s *Server) handleNativeXraySaveClient(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		InboundID int64  `json:"inbound_id"`
		Alias     string `json:"alias"`
		Email     string `json:"email"`
		LimitGB   int64  `json:"limit_gb"`
		Days      int    `json:"days"`
		Flow      string `json:"flow"`
		TGUserID  *int64 `json:"tg_user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeDetailError(w, 422, "Invalid client payload")
		return
	}
	ib, err := s.Store.GetXrayInbound(body.InboundID)
	if err != nil || ib == nil {
		writeDetailError(w, 404, "Инбаунд не найден")
		return
	}
	alias := strings.TrimSpace(body.Alias)
	email := strings.TrimSpace(body.Email)
	if email == "" {
		email = alias
	}
	if email == "" {
		writeDetailError(w, 422, "Укажите имя или email клиента")
		return
	}
	if alias == "" {
		alias = email
	}
	uid := vpn.GenerateUUIDv4()
	// Ensure email uniqueness per inbound by appending short suffix if needed
	uniqueEmail := fmt.Sprintf("%s_%s", strings.ReplaceAll(email, " ", "_"), uid[:6])
	subTok := vpn.GenerateSubToken()
	paidUntil := ""
	if body.Days > 0 {
		paidUntil = time.Now().AddDate(0, 0, body.Days).Format("2006-01-02") + " 23:59:59"
	}
	flow := strings.TrimSpace(body.Flow)
	if flow == "" && ib.Network == "tcp" && ib.Security == "reality" {
		flow = ib.Flow
	}
	cli := db.XrayClient{
		UUID:      uid,
		InboundID: ib.ID,
		Email:     uniqueEmail,
		Alias:     alias,
		SubToken:  subTok,
		Flow:      flow,
		LimitGB:   body.LimitGB,
		PaidUntil: paidUntil,
		Enabled:   true,
		TGUserID:  body.TGUserID,
	}
	if err := s.Store.SaveXrayClient(cli); err != nil {
		writeDetailError(w, 500, "Ошибка сохранения клиента: "+err.Error())
		return
	}
	applyMsg, applyErr := s.VPN.ApplyNativeXrayConfig()
	shareURI := vpn.BuildInboundShareURI(*ib, cli, s.xrayPublicHost())
	subURL := ""
	if base := s.subBaseURL(r); base != "" {
		subURL = base + "/sub/" + subTok
	}
	png, _ := qrcode.Encode(shareURI, qrcode.Medium, 240)
	det := fmt.Sprintf("uuid=%s,inb=%d,alias=%s", uid, ib.ID, alias)
	s.Store.LogAudit("XRAY_CLIENT_CREATE", nil, &det, &adm.ID)
	resp := map[string]any{
		"ok":        true,
		"client":    cli,
		"share_uri": shareURI,
		"sub_url":   subURL,
		"qr_b64":    base64.StdEncoding.EncodeToString(png),
		"apply_msg": applyMsg,
	}
	if applyErr != nil {
		resp["apply_error"] = applyErr.Error()
	}
	writeJSON(w, 200, resp)
}

func (s *Server) handleNativeXrayClientAction(w http.ResponseWriter, r *http.Request, rest string, adm *AdminPrincipal) {
	parts := strings.Split(rest, "/")
	uid := parts[0]
	if len(uid) < 8 {
		writeDetailError(w, 400, "Invalid UUID")
		return
	}
	if r.Method == http.MethodDelete && len(parts) == 1 {
		_ = s.Store.DeleteXrayClient(uid)
		applyMsg, _ := s.VPN.ApplyNativeXrayConfig()
		det := "uuid=" + uid
		s.Store.LogAudit("XRAY_CLIENT_DELETE", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "apply_msg": applyMsg})
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "toggle":
			en, err := s.Store.ToggleXrayClient(uid)
			if err != nil {
				writeDetailError(w, 404, err.Error())
				return
			}
			applyMsg, _ := s.VPN.ApplyNativeXrayConfig()
			writeJSON(w, 200, map[string]any{"ok": true, "enabled": en, "apply_msg": applyMsg})
			return
		case "reset-traffic":
			_ = s.Store.ResetXrayClientTraffic(uid)
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
	}
	writeDetailError(w, 404, "Not Found")
}

func (s *Server) handleNativeXrayApply(w http.ResponseWriter, adm *AdminPrincipal) {
	msg, err := s.VPN.ApplyNativeXrayConfig()
	if err != nil {
		writeDetailError(w, 400, err.Error())
		return
	}
	det := msg
	s.Store.LogAudit("XRAY_APPLY", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": msg})
}

func (s *Server) handleNativeXraySyncTraffic(w http.ResponseWriter) {
	n, err := s.VPN.SyncNativeXrayTraffic()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "updated": n})
}

func (s *Server) handleNativeXrayPublicHost(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host string `json:"host"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Host) == "" {
		writeDetailError(w, 422, "Укажите публичный IP или домен")
		return
	}
	_ = s.Store.SetSetting("xray_public_host", strings.TrimSpace(body.Host))
	writeJSON(w, 200, map[string]any{"ok": true, "public_host": strings.TrimSpace(body.Host)})
}

// handlePublicSubscription serves GET /sub/{token} compatible with Hiddify, Happ, Streisand, v2rayN, and Nekobox.
func (s *Server) handlePublicSubscription(w http.ResponseWriter, token string) {
	token = strings.TrimSpace(token)
	if len(token) < 16 || len(token) > 128 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	clients, err := s.Store.ListXrayClientsBySubToken(token)
	if err != nil || len(clients) == 0 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	inbounds, _ := s.Store.ListXrayInbounds()
	ibByID := map[int64]db.XrayInbound{}
	for _, ib := range inbounds {
		if ib.Enabled {
			ibByID[ib.ID] = ib
		}
	}
	pubHost := s.xrayPublicHost()
	now := time.Now()

	var lines []string
	var totalUp, totalDown, totalLimit int64
	var maxExpire int64
	title := s.Cfg.ProjectName

	for _, c := range clients {
		totalUp += c.UpBytes
		totalDown += c.DownBytes
		if c.LimitGB > 0 {
			totalLimit += c.LimitGB * 1024 * 1024 * 1024
		}
		if c.PaidUntil != "" {
			if exp, err := db.ParsePaidUntil(c.PaidUntil); err == nil && exp.Unix() > maxExpire {
				maxExpire = exp.Unix()
			}
		}
		if c.Alias != "" {
			title = s.Cfg.ProjectName + " · " + c.Alias
		}
		if !vpn.IsXrayClientActive(c, now) {
			continue
		}
		if ib, ok := ibByID[c.InboundID]; ok {
			lines = append(lines, vpn.BuildInboundShareURI(ib, c, pubHost))
		}
	}

	raw := strings.Join(lines, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Profile-Update-Interval", "12")
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title)))
	w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", totalUp, totalDown, totalLimit, maxExpire))
	w.WriteHeader(200)
	_, _ = w.Write([]byte(encoded))
}

func (s *Server) dispatchNativeXrayRoute(w http.ResponseWriter, r *http.Request, path string, adm *AdminPrincipal) {
	sub := strings.TrimPrefix(path, "/api/xray/native/")
	switch {
	case sub == "overview" && r.Method == http.MethodGet:
		s.handleNativeXrayOverview(w, r)
	case sub == "keygen" && r.Method == http.MethodPost:
		s.handleNativeXrayKeygen(w, r)
	case sub == "apply" && r.Method == http.MethodPost:
		s.handleNativeXrayApply(w, adm)
	case sub == "sync-traffic" && r.Method == http.MethodPost:
		s.handleNativeXraySyncTraffic(w)
	case sub == "public-host" && r.Method == http.MethodPost:
		s.handleNativeXrayPublicHost(w, r)
	case sub == "inbounds" && r.Method == http.MethodPost:
		s.handleNativeXraySaveInbound(w, r, 0, adm)
	case strings.HasPrefix(sub, "inbounds/"):
		rest := strings.TrimPrefix(sub, "inbounds/")
		parts := strings.Split(rest, "/")
		id, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || id <= 0 {
			writeDetailError(w, 400, "Invalid inbound id")
			return
		}
		if len(parts) == 1 && r.Method == http.MethodPut {
			s.handleNativeXraySaveInbound(w, r, id, adm)
		} else if len(parts) == 1 && r.Method == http.MethodDelete {
			s.handleNativeXrayDeleteInbound(w, id, adm)
		} else if len(parts) == 2 && parts[1] == "toggle" && r.Method == http.MethodPost {
			s.handleNativeXrayToggleInbound(w, id, adm)
		} else {
			writeDetailError(w, 405, "Method Not Allowed")
		}
	case sub == "clients" && r.Method == http.MethodPost:
		s.handleNativeXraySaveClient(w, r, adm)
	case strings.HasPrefix(sub, "clients/"):
		s.handleNativeXrayClientAction(w, r, strings.TrimPrefix(sub, "clients/"), adm)
	default:
		writeDetailError(w, 404, "Not Found")
	}
}
