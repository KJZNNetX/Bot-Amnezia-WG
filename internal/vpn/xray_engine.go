package vpn

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

const (
	NativeXrayContainer = "kjzn-xray"
	NativeXrayAPIPort   = 10085
)

// GenerateRealityKeypair generates a native X25519 Reality keypair in the exact base64.RawURLEncoding format used by xray x25519.
func GenerateRealityKeypair() (privateKey, publicKey, shortID string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	privateKey = base64.RawURLEncoding.EncodeToString(priv.Bytes())
	publicKey = base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	var sid [4]byte
	_, _ = rand.Read(sid[:])
	shortID = hex.EncodeToString(sid[:])
	return privateKey, publicKey, shortID, nil
}

// GenerateSubToken creates an unguessable 192-bit URL-safe subscription token.
func GenerateSubToken() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// IsXrayClientActive returns true if the client is enabled, not expired, and within its GB traffic quota.
func IsXrayClientActive(c db.XrayClient, now time.Time) bool {
	if !c.Enabled {
		return false
	}
	if c.LimitGB > 0 && (c.UpBytes+c.DownBytes) >= c.LimitGB*1024*1024*1024 {
		return false
	}
	if c.PaidUntil != "" {
		if exp, err := db.ParsePaidUntil(c.PaidUntil); err == nil && now.After(exp) {
			return false
		}
	}
	return true
}

// BuildInboundShareURI generates the exact vless:// or trojan:// share link for a client in an inbound.
func BuildInboundShareURI(ib db.XrayInbound, c db.XrayClient, publicHost string) string {
	host := strings.TrimSpace(publicHost)
	if host == "" {
		host = "your-server-ip"
	}
	remark := c.Alias
	if remark == "" {
		remark = c.Email
	}
	if ib.Remark != "" {
		remark = ib.Remark + " · " + remark
	}
	if ib.Protocol == "trojan" {
		q := url.Values{}
		q.Set("type", ib.Network)
		q.Set("security", ib.Security)
		if ib.SNI != "" {
			q.Set("sni", ib.SNI)
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", c.UUID, host, ib.Port, q.Encode(), url.PathEscape(remark))
	}
	sid := ""
	if parts := strings.Split(ib.ShortIDs, ","); len(parts) > 0 {
		sid = strings.TrimSpace(parts[0])
	}
	flow := c.Flow
	if flow == "" && ib.Network == "tcp" && ib.Security == "reality" {
		flow = ib.Flow
	}
	if ib.Network != "tcp" {
		flow = ""
	}
	q := url.Values{}
	q.Set("type", ib.Network)
	q.Set("security", ib.Security)
	if ib.Security == "reality" {
		q.Set("pbk", ib.PublicKey)
		q.Set("fp", ib.Fingerprint)
		q.Set("sni", ib.SNI)
		if sid != "" {
			q.Set("sid", sid)
		}
		q.Set("spx", "/")
	}
	if flow != "" {
		q.Set("flow", flow)
	}
	if (ib.Network == "ws" || ib.Network == "xhttp") && ib.Path != "" {
		q.Set("path", ib.Path)
	}
	if ib.Network == "grpc" && ib.ServiceName != "" {
		q.Set("serviceName", ib.ServiceName)
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", c.UUID, host, ib.Port, q.Encode(), url.PathEscape(remark))
}

// BuildNativeXrayConfig builds a complete, valid Xray-core config.json from all enabled SQLite inbounds & clients.
func BuildNativeXrayConfig(inbounds []db.XrayInbound, clients []db.XrayClient, now time.Time) ([]byte, error) {
	byInbound := map[int64][]db.XrayClient{}
	for _, c := range clients {
		if IsXrayClientActive(c, now) {
			byInbound[c.InboundID] = append(byInbound[c.InboundID], c)
		}
	}

	inbList := []map[string]any{
		{
			"tag":      "api",
			"listen":   "127.0.0.1",
			"port":     NativeXrayAPIPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": "127.0.0.1"},
		},
	}

	for _, ib := range inbounds {
		if !ib.Enabled {
			continue
		}
		cList := []map[string]any{}
		for _, c := range byInbound[ib.ID] {
			if ib.Protocol == "trojan" {
				cList = append(cList, map[string]any{
					"password": c.UUID,
					"email":    c.Email,
				})
			} else {
				entry := map[string]any{
					"id":    c.UUID,
					"email": c.Email,
				}
				fl := c.Flow
				if fl == "" {
					fl = ib.Flow
				}
				if ib.Network == "tcp" && ib.Security == "reality" && fl != "" {
					entry["flow"] = fl
				}
				cList = append(cList, entry)
			}
		}

		settings := map[string]any{"clients": cList}
		if ib.Protocol == "vless" {
			settings["decryption"] = "none"
		}

		stream := map[string]any{
			"network":  ib.Network,
			"security": ib.Security,
		}
		if ib.Security == "reality" {
			var sids []string
			for _, p := range strings.Split(ib.ShortIDs, ",") {
				if p = strings.TrimSpace(p); p != "" {
					sids = append(sids, p)
				}
			}
			if len(sids) == 0 {
				sids = []string{""}
			}
			dest := ib.Dest
			if dest == "" {
				dest = ib.SNI + ":443"
			}
			stream["realitySettings"] = map[string]any{
				"show":        false,
				"dest":        dest,
				"xver":        0,
				"serverNames": []string{ib.SNI},
				"privateKey":  ib.PrivateKey,
				"shortIds":    sids,
			}
		}
		switch ib.Network {
		case "ws":
			stream["wsSettings"] = map[string]any{"path": ib.Path}
		case "grpc":
			stream["grpcSettings"] = map[string]any{"serviceName": ib.ServiceName}
		case "xhttp":
			stream["xhttpSettings"] = map[string]any{"path": ib.Path}
		}

		inbObj := map[string]any{
			"tag":            ib.Tag,
			"listen":         ib.Listen,
			"port":           ib.Port,
			"protocol":       ib.Protocol,
			"settings":       settings,
			"streamSettings": stream,
		}
		if ib.Sniffing {
			inbObj["sniffing"] = map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls", "quic"},
			}
		}
		inbList = append(inbList, inbObj)
	}

	cfg := map[string]any{
		"log": map[string]any{"loglevel": "warning"},
		"api": map[string]any{
			"tag":      "api",
			"services": []string{"HandlerService", "LoggerService", "StatsService"},
		},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
		},
		"inbounds": inbList,
		"outbounds": []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
			{"tag": "block", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
				{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "block"},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// NativeXrayStatus returns live container status & version of the dedicated kjzn-xray engine.
func (e *Engine) NativeXrayStatus() map[string]any {
	res := e.execArgv(4*time.Second, []string{"docker", "inspect", "-f", "{{.State.Status}}", NativeXrayContainer})
	status := "not_installed"
	if res != nil && res.ReturnCode == 0 {
		status = strings.TrimSpace(res.Stdout)
	}
	ver := ""
	if status == "running" {
		if vr := e.execArgv(4*time.Second, []string{"docker", "exec", NativeXrayContainer, "xray", "version"}); vr != nil && vr.ReturnCode == 0 {
			ver, _, _ = strings.Cut(strings.TrimSpace(vr.Stdout), "\n")
		}
	}
	return map[string]any{
		"container": NativeXrayContainer,
		"status":    status,
		"running":   status == "running",
		"version":   ver,
	}
}

// ApplyNativeXrayConfig builds config.json from SQLite, validates via `xray run -test`, and restarts kjzn-xray.
func (e *Engine) ApplyNativeXrayConfig() (string, error) {
	inbounds, err := e.Store.ListXrayInbounds()
	if err != nil {
		return "", err
	}
	clients, err := e.Store.ListXrayClients(0)
	if err != nil {
		return "", err
	}
	raw, err := BuildNativeXrayConfig(inbounds, clients, time.Now())
	if err != nil {
		return "", err
	}

	xrayDir := filepath.Join(e.Cfg.DataDir, "xray")
	if err := os.MkdirAll(xrayDir, 0o755); err != nil {
		return "", err
	}
	tmpPath := filepath.Join(xrayDir, "config.json.new")
	finalPath := filepath.Join(xrayDir, "config.json")
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		return "", err
	}

	// Validate inside kjzn-xray container if running
	st := e.NativeXrayStatus()
	if running, _ := st["running"].(bool); running {
		tRes := e.execArgv(8*time.Second, []string{"docker", "exec", NativeXrayContainer, "xray", "run", "-test", "-c", "/etc/xray/config.json.new"})
		if tRes == nil || tRes.ReturnCode != 0 {
			errMsg := "xray -test failed"
			if tRes != nil {
				errMsg = strings.TrimSpace(tRes.Stdout + " " + tRes.Stderr)
			}
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("валидация Xray не пройдена: %s", errMsg)
		}
		if err := os.Rename(tmpPath, finalPath); err != nil {
			return "", err
		}
		_ = e.execArgv(12*time.Second, []string{"docker", "restart", NativeXrayContainer})
		return "Конфиг прошёл xray -test и применён к kjzn-xray", nil
	}
	_ = os.Rename(tmpPath, finalPath)
	return "config.json сохранён (контейнер kjzn-xray ещё не запущен)", nil
}

// SyncNativeXrayTraffic pulls per-user uplink/downlink counters from kjzn-xray StatsService and updates SQLite.
func (e *Engine) SyncNativeXrayTraffic() (int, error) {
	res := e.execArgv(6*time.Second, []string{"docker", "exec", NativeXrayContainer, "xray", "api", "statsquery", "--server=127.0.0.1:10085", "-reset"})
	if res == nil || res.ReturnCode != 0 {
		return 0, fmt.Errorf("xray statsquery unavailable")
	}
	var parsed struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
		return 0, err
	}
	deltas := map[string][2]int64{} // email -> [up, down]
	for _, s := range parsed.Stat {
		// Format: user>>>EMAIL>>>traffic>>>uplink|downlink
		parts := strings.Split(s.Name, ">>>")
		if len(parts) == 4 && parts[0] == "user" && parts[2] == "traffic" {
			cur := deltas[parts[1]]
			if parts[3] == "uplink" {
				cur[0] += s.Value
			} else if parts[3] == "downlink" {
				cur[1] += s.Value
			}
			deltas[parts[1]] = cur
		}
	}
	updated := 0
	for email, d := range deltas {
		if err := e.Store.AddXrayClientTraffic(email, d[0], d[1]); err == nil {
			updated++
		}
	}
	return updated, nil
}
