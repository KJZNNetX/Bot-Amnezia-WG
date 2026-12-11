package webapp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/cli"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

var nodeIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,32}$`)

// ReloadNodesFromDB refreshes s.Cfg.Nodes from enabled rows in SQLite so node edits apply live without restart.
func (s *Server) ReloadNodesFromDB() {
	if s.Store == nil {
		return
	}
	managed, err := s.Store.ListNodes()
	if err != nil || len(managed) == 0 {
		return
	}
	specs := make([]config.NodeSpec, 0, len(managed))
	for _, m := range managed {
		if m.Enabled {
			specs = append(specs, m.ToNodeSpec())
		}
	}
	if len(specs) > 0 {
		s.Cfg.Nodes = specs
		if s.VPN != nil {
			s.VPN.InvalidateStatsCache()
		}
	}
}

func (s *Server) handleNodesList(w http.ResponseWriter, _ *http.Request) {
	if s.Store == nil {
		writeJSON(w, 200, map[string]any{"ok": true, "nodes": []any{}})
		return
	}
	_ = s.Store.SeedNodesFromConfig(s.Cfg.Nodes)
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "nodes": nodes})
}

func (s *Server) handleNodeUpsert(w http.ResponseWriter, r *http.Request, explicitID string, adm *AdminPrincipal) {
	var body db.ManagedNode
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeDetailError(w, 422, "Invalid node payload")
		return
	}
	if explicitID != "" {
		body.ID = explicitID
	}
	body.ID = strings.TrimSpace(body.ID)
	if body.ID == "" {
		body.ID = "node_" + strings.ToLower(strings.ReplaceAll(strings.TrimSpace(body.Host), ".", "_"))
	}
	if !nodeIDRe.MatchString(body.ID) {
		writeDetailError(w, 422, "ID ноды: 2–32 символа (a-z, 0-9, _, -)")
		return
	}
	body.Alias = strings.TrimSpace(body.Alias)
	body.Host = strings.TrimSpace(body.Host)
	if body.Alias == "" || body.Host == "" {
		writeDetailError(w, 422, "Укажите название (alias) и адрес (host) ноды")
		return
	}
	if body.Container == "" {
		body.Container = "amnezia-awg2"
	}
	if !containerNameRe.MatchString(body.Container) {
		writeDetailError(w, 422, "Недопустимое имя контейнера")
		return
	}
	if body.Name == "" {
		body.Name = body.Container
	}
	if body.Iface == "" {
		body.Iface = "awg0"
	}
	if body.Port == "" {
		body.Port = "22"
	}
	if body.User == "" {
		body.User = "root"
	}
	if body.WGCmd == "" {
		body.WGCmd = "awg"
	}
	if r.Method == http.MethodPost {
		body.Enabled = true
	}
	if err := s.Store.UpsertNode(body); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	s.ReloadNodesFromDB()
	det := fmt.Sprintf("node=%s,host=%s,agent=%v", body.ID, body.Host, body.AgentURL != "")
	s.Store.LogAudit("NODE_SAVE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "node": body})
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, id string, adm *AdminPrincipal) {
	if !nodeIDRe.MatchString(id) {
		writeDetailError(w, 400, "Invalid node id")
		return
	}
	if err := s.Store.DeleteNode(id); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	s.ReloadNodesFromDB()
	det := "node=" + id
	s.Store.LogAudit("NODE_DELETE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleNodeIssuePKI(w http.ResponseWriter, id string, adm *AdminPrincipal) {
	if !nodeIDRe.MatchString(id) {
		writeDetailError(w, 400, "Invalid node id")
		return
	}
	nodes, err := s.Store.ListNodes()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	var target *db.ManagedNode
	for i := range nodes {
		if nodes[i].ID == id {
			target = &nodes[i]
			break
		}
	}
	if target == nil {
		writeDetailError(w, 404, "Нода не найдена")
		return
	}
	if target.Host == "local" {
		writeDetailError(w, 400, "Локальной ноде mTLS-агент не требуется")
		return
	}
	certsDir := filepath.Join(s.Cfg.DataDir, "certs")
	certPath, keyPath, err := cli.IssueNodeCert(certsDir, target.ID, target.Host)
	if err != nil {
		writeDetailError(w, 400, "Ошибка выпуска сертификата: "+err.Error())
		return
	}
	caPath := filepath.Join(certsDir, "ca.crt")
	installCmd := fmt.Sprintf(
		"scp -P %s %s %s %s %s@%s:/etc/vpn-node-agent/ && ssh -p %s %s@%s \"curl -fsSL https://github.com/KJZNNetX/Bot-Amnezia-WG/releases/latest/download/vpn-node-agent-linux-amd64 -o /opt/vpn-node-agent/vpn-node-agent && chmod 755 /opt/vpn-node-agent/vpn-node-agent && systemctl restart vpn-node-agent\"",
		target.Port, caPath, certPath, keyPath, target.User, target.Host, target.Port, target.User, target.Host,
	)
	det := fmt.Sprintf("node=%s,ip=%s", target.ID, target.Host)
	s.Store.LogAudit("NODE_PKI_ISSUE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"ca_path":     caPath,
		"cert_path":   certPath,
		"key_path":    keyPath,
		"agent_url":   fmt.Sprintf("https://%s:9443", target.Host),
		"install_cmd": installCmd,
	})
}
