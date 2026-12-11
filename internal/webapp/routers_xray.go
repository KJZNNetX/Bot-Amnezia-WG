package webapp

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

func (s *Server) handleXrayInbounds(w http.ResponseWriter, _ *http.Request) {
	inbounds := []vpn.XrayInboundInfo{}
	for i := range s.Cfg.Nodes {
		n := &s.Cfg.Nodes[i]
		if n.Host == "local" {
			inbounds = append(inbounds, s.VPN.DiscoverLocalXrayInbounds(n)...)
		}
	}
	clients, _ := s.Store.ListVLESSClients()
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"inbounds": inbounds,
		"clients":  clients,
	})
}

func (s *Server) handleXrayClientCreate(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Email     string `json:"email"`
		Alias     string `json:"alias"`
		NodeID    string `json:"node_id"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		PublicKey string `json:"public_key"`
		SNI       string `json:"sni"`
		ShortID   string `json:"short_id"`
		Flow      string `json:"flow"`
		Days      int    `json:"days"`
		TGUserID  *int64 `json:"tg_user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeDetailError(w, 422, "Invalid VLESS client payload")
		return
	}
	email := strings.TrimSpace(body.Email)
	if email == "" {
		email = strings.TrimSpace(body.Alias)
	}
	if email == "" {
		writeDetailError(w, 422, "Укажите имя/email клиента")
		return
	}
	if body.Host == "" {
		body.Host = "example.com"
	}
	if body.Port <= 0 {
		body.Port = 443
	}
	if body.SNI == "" {
		body.SNI = "www.google.com"
	}
	if body.Days <= 0 {
		body.Days = 30
	}
	uid := vpn.GenerateUUIDv4()
	alias := body.Alias
	if alias == "" {
		alias = email
	}
	uri := vpn.BuildVLESSRealityURI(uid, body.Host, body.Port, body.PublicKey, body.SNI, body.ShortID, body.Flow, "chrome", alias)
	paidUntil := time.Now().AddDate(0, 0, body.Days).Format("2006-01-02") + " 23:59:59"

	cliRec := db.VLESSClient{
		UUID:      uid,
		Email:     email,
		NodeID:    body.NodeID,
		TGUserID:  body.TGUserID,
		Alias:     alias,
		PaidUntil: paidUntil,
		Enabled:   true,
		VLESSURI:  uri,
	}
	if err := s.Store.UpsertVLESSClient(cliRec); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	png, _ := qrcode.Encode(uri, qrcode.Medium, 240)
	det := fmt.Sprintf("uuid=%s,email=%s,node=%s", uid, email, body.NodeID)
	s.Store.LogAudit("VLESS_CREATE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"client":    cliRec,
		"vless_uri": uri,
		"qr_b64":    base64.StdEncoding.EncodeToString(png),
	})
}

func (s *Server) handleXrayClientDelete(w http.ResponseWriter, uuid string, adm *AdminPrincipal) {
	uuid = strings.TrimSpace(uuid)
	if len(uuid) < 8 || len(uuid) > 64 {
		writeDetailError(w, 400, "Invalid UUID")
		return
	}
	if err := s.Store.DeleteVLESSClient(uuid); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	det := "uuid=" + uuid
	s.Store.LogAudit("VLESS_DELETE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleXrayClientQR(w http.ResponseWriter, uuid string) {
	list, _ := s.Store.ListVLESSClients()
	for _, c := range list {
		if c.UUID == uuid {
			png, err := qrcode.Encode(c.VLESSURI, qrcode.Medium, 260)
			if err != nil {
				writeDetailError(w, 500, err.Error())
				return
			}
			w.Header().Set("Content-Type", "image/png")
			w.WriteHeader(200)
			_, _ = w.Write(png)
			return
		}
	}
	writeDetailError(w, 404, "VLESS client not found")
}

func (s *Server) handleServerLogs(w http.ResponseWriter, r *http.Request, side string) {
	target, _, _ := s.resolveTargetSide(side)
	if target == nil {
		writeDetailError(w, 404, "Сервер не найден")
		return
	}
	container := strings.TrimSpace(r.URL.Query().Get("container"))
	if container == "" {
		container = target.Name
	}
	if !containerNameRe.MatchString(container) {
		writeDetailError(w, 400, "Invalid container name")
		return
	}
	lines := 80
	if ls := r.URL.Query().Get("lines"); ls != "" {
		if n, err := strconv.Atoi(ls); err == nil && n >= 10 && n <= 300 {
			lines = n
		}
	}
	logs, err := s.VPN.GetContainerLogs(target, container, lines)
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":        true,
		"container": container,
		"logs":      logs,
	})
}
