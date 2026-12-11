package vpn

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
)

// GenerateUUIDv4 returns a cryptographically random RFC 4122 UUIDv4 string.
func GenerateUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// BuildVLESSRealityURI formats a standard VLESS Reality share link compatible with v2rayN, Hiddify, Streisand, and Nekobox.
func BuildVLESSRealityURI(uuid, host string, port int, pubKey, sni, shortID, flow, fp, remark string) string {
	if port <= 0 {
		port = 443
	}
	if fp == "" {
		fp = "chrome"
	}
	if flow == "" {
		flow = "xtls-rprx-vision"
	}
	q := url.Values{}
	q.Set("type", "tcp")
	q.Set("security", "reality")
	if pubKey != "" {
		q.Set("pbk", pubKey)
	}
	q.Set("fp", fp)
	if sni != "" {
		q.Set("sni", sni)
	}
	if shortID != "" {
		q.Set("sid", shortID)
	}
	q.Set("spx", "/")
	q.Set("flow", flow)
	frag := url.PathEscape(strings.TrimSpace(remark))
	if frag == "" {
		frag = "KJZNNETx-VLESS"
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", uuid, host, port, q.Encode(), frag)
}

// XrayInboundInfo describes a discovered Xray/3X-UI inbound on a node.
type XrayInboundInfo struct {
	NodeID       string `json:"node_id"`
	NodeAlias    string `json:"node_alias"`
	Tag          string `json:"tag"`
	Protocol     string `json:"protocol"`
	Port         int    `json:"port"`
	Security     string `json:"security"`
	SNI          string `json:"sni"`
	PublicKey    string `json:"public_key"`
	ShortID      string `json:"short_id"`
	ClientsCount int    `json:"clients_count"`
	Source       string `json:"source"`
}

// GetContainerLogs retrieves the last N lines of a Docker container log on a local or remote node.
func (e *Engine) GetContainerLogs(node *config.NodeSpec, container string, lines int) (string, error) {
	if node == nil {
		return "", fmt.Errorf("node not found")
	}
	if lines < 10 {
		lines = 50
	}
	if lines > 300 {
		lines = 300
	}
	if container == "" {
		container = node.Name
	}
	if node.Host == "local" {
		res := e.execArgv(8*time.Second, []string{"docker", "logs", "--tail", strconv.Itoa(lines), container})
		if res == nil {
			return "", fmt.Errorf("docker logs failed")
		}
		out := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		return out, nil
	}
	if e.HasAgent(node) {
		resp := e.AgentRequest(node, "GET", fmt.Sprintf("/logs/%s?lines=%d", url.PathEscape(container), lines), nil, 10*time.Second)
		if resp != nil {
			if ok, _ := resp["ok"].(bool); ok {
				if l, ok2 := resp["logs"].(string); ok2 {
					return l, nil
				}
			}
		}
	}
	out, ok := e.RunSSHCmd(node.Host, node.PortStr(), fmt.Sprintf("sudo docker logs --tail %d %s 2>&1", lines, ShellQuote(container)), 10*time.Second, node.User)
	if !ok {
		return "", fmt.Errorf("failed to fetch remote logs")
	}
	return strings.TrimSpace(out), nil
}

// DiscoverLocalXrayInbounds inspects local 3X-UI / Xray config JSON (read-only) to surface active VLESS inbounds.
func (e *Engine) DiscoverLocalXrayInbounds(node *config.NodeSpec) []XrayInboundInfo {
	if node == nil || node.Host != "local" {
		return nil
	}
	var out []XrayInboundInfo
	// Try reading running 3x-ui xray config (if 3x-ui container is present)
	res := e.execArgv(5*time.Second, []string{"docker", "exec", "3x-ui", "cat", "/app/bin/config.json"})
	if res == nil || res.ReturnCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		// Fallback: check local /etc/xray/config.json
		if raw, err := os.ReadFile("/etc/xray/config.json"); err == nil {
			res = &ExecResult{ReturnCode: 0, Stdout: string(raw)}
		} else {
			return out
		}
	}
	var parsed struct {
		Inbounds []struct {
			Tag      string `json:"tag"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Settings struct {
				Clients []map[string]any `json:"clients"`
			} `json:"settings"`
			StreamSettings struct {
				Security        string `json:"security"`
				RealitySettings struct {
					ServerNames []string `json:"serverNames"`
					ShortIds    []string `json:"shortIds"`
				} `json:"realitySettings"`
			} `json:"streamSettings"`
		} `json:"inbounds"`
	}
	if json.Unmarshal([]byte(res.Stdout), &parsed) != nil {
		return out
	}
	for _, inb := range parsed.Inbounds {
		if inb.Protocol != "vless" && inb.Protocol != "vmess" && inb.Protocol != "trojan" {
			continue
		}
		sni := ""
		if len(inb.StreamSettings.RealitySettings.ServerNames) > 0 {
			sni = inb.StreamSettings.RealitySettings.ServerNames[0]
		}
		sid := ""
		if len(inb.StreamSettings.RealitySettings.ShortIds) > 0 {
			sid = inb.StreamSettings.RealitySettings.ShortIds[0]
		}
		out = append(out, XrayInboundInfo{
			NodeID:       node.ID,
			NodeAlias:    node.Alias,
			Tag:          inb.Tag,
			Protocol:     inb.Protocol,
			Port:         inb.Port,
			Security:     inb.StreamSettings.Security,
			SNI:          sni,
			ShortID:      sid,
			ClientsCount: len(inb.Settings.Clients),
			Source:       "3x-ui/xray",
		})
	}
	return out
}
