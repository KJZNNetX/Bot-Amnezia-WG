// Package vpn implements WireGuard/AmneziaWG management, mTLS agent client, QoS, and telemetry.
package vpn

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
)

var (
	IfaceRe       = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
	WGKeyRe       = regexp.MustCompile(`^[A-Za-z0-9+/=]{40,64}$`)
	nonAlnumRe    = regexp.MustCompile(`[^A-Za-z0-9]+`)
	wordAlnumRe   = regexp.MustCompile(`[A-Za-z0-9]+`)
	safeAliasRe   = regexp.MustCompile(`[^a-zA-Z0-9_-]`)
	endpointRe    = regexp.MustCompile(`Endpoint\s*=\s*([^:\s]+):(\d+)`)
	listenPortRe  = regexp.MustCompile(`ListenPort\s*=\s*(\d+)`)
	pskRe         = regexp.MustCompile(`PresharedKey\s*=\s*(\S+)`)
	PrivKeyConfRe = regexp.MustCompile(`PrivateKey\s*=\s*(\S+)`)
	AddrConfRe    = regexp.MustCompile(`Address\s*=\s*([0-9.]+)/`)

	zlibPool = sync.Pool{
		New: func() any { return zlib.NewWriter(nil) },
	}
)

func ValidateVPNIP(ipStr, subnetStr string) bool {
	if ipStr == "" || strings.ContainsRune(ipStr, '%') {
		return false
	}
	if subnetStr == "" {
		subnetStr = "10.8.0.0/16"
	}
	pfx, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		pfx = netip.MustParsePrefix("10.8.0.0/16")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	return err == nil && addr.Is4() && pfx.Masked().Contains(addr)
}

func isMarkdownMeta(r rune) bool {
	switch r {
	case '*', '_', '`', '[', ']', '(', ')', '~', '>', '#', '+', '=', '|', '{', '}', '.', '!', '\\', '-':
		return true
	}
	return false
}

func SanitizeAlias(text string) string {
	trimmed := strings.TrimSpace(text)
	runes := []rune(trimmed)
	if len(runes) > 30 {
		runes = runes[:30]
	}
	var b strings.Builder
	for _, r := range runes {
		if !isMarkdownMeta(r) {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "Без имени"
	}
	return out
}

func FormatBytes(size float64) string {
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	for _, u := range units {
		if size < 1024.0 {
			return fmt.Sprintf("%.2f %s", size, u)
		}
		size /= 1024.0
	}
	return fmt.Sprintf("%.2f ПБ", size)
}

func GetOnlineEmoji(handshakeTS int64) string {
	if handshakeTS <= 0 {
		return "⚫"
	}
	delta := time.Since(time.Unix(handshakeTS, 0))
	if delta < 3*time.Minute {
		return "🟢"
	}
	if delta < time.Hour {
		return "🟡"
	}
	return "🔴"
}

func GetClassID(ipStr string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", err
	}
	if addr.Is6() {
		return "ffff", nil
	}
	b := addr.As4()
	return fmt.Sprintf("%x%02x", b[2], b[3]), nil
}

// ServerTag extracts a short clean server tag without false matches on "SERVER" ("SE").
func ServerTag(server string, nodes []config.NodeSpec) string {
	if server == "" {
		return ""
	}
	for _, n := range nodes {
		if server == n.Alias || server == n.Name || server == n.ID {
			raw := n.ID
			if raw == "" {
				raw = n.Name
			}
			if raw == "" {
				raw = n.Alias
			}
			clean := nonAlnumRe.ReplaceAllString(raw, "")
			if len(clean) > 12 {
				clean = clean[:12]
			}
			if clean != "" {
				return clean
			}
		}
	}
	words := wordAlnumRe.FindAllString(strings.ToUpper(server), -1)
	wordSet := make(map[string]bool, len(words))
	for _, w := range words {
		wordSet[w] = true
	}
	for _, code := range []string{"RU", "SE", "DE", "NL", "US", "FI", "PL"} {
		if wordSet[code] {
			return code
		}
	}
	clean := nonAlnumRe.ReplaceAllString(server, "")
	if len(clean) > 12 {
		clean = clean[:12]
	}
	return clean
}

func CleanHost(rawHost, seHost string) string {
	target := rawHost
	if rawHost == "" || rawHost == "local" {
		target = seHost
		if target == "" {
			target = os.Getenv("SE_HOST")
		}
	}
	if idx := strings.LastIndexByte(target, '@'); idx >= 0 {
		target = target[idx+1:]
	}
	return strings.TrimFunc(target, unicode.IsSpace)
}

func pyJSONQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || (r >= 0x80 && r <= 0xffff) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else if r > 0xffff {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ConfToAmneziaVPNLink builds a Qt qCompress + zlib vpn:// deep link for AmneziaVPN.
func ConfToAmneziaVPNLink(confText, alias, serverAlias, seHost string) string {
	if confText == "" {
		return ""
	}
	if alias == "" {
		alias = "Client"
	}
	if serverAlias == "" {
		serverAlias = "VPN"
	}
	cleanConf := strings.ReplaceAll(confText, "\r\n", "\n")
	rawHost := "127.0.0.1"
	port := "51820"
	if m := endpointRe.FindStringSubmatch(cleanConf); len(m) == 3 {
		rawHost = m[1]
		port = m[2]
	}
	host := CleanHost(rawHost, seHost)
	innerJSON := `{"config": ` + pyJSONQuote(cleanConf) + `}`
	desc := alias + " (" + serverAlias + ")"

	var payload strings.Builder
	payload.Grow(len(innerJSON) + 320)
	payload.WriteString("{\n")
	payload.WriteString("    \"containers\": [\n")
	payload.WriteString("        {\n")
	payload.WriteString("            \"container\": \"amnezia-awg\",\n")
	payload.WriteString("            \"awg\": {\n")
	payload.WriteString("                \"isThirdPartyConfig\": true,\n")
	payload.WriteString("                \"last_config\": " + pyJSONQuote(innerJSON) + ",\n")
	payload.WriteString("                \"port\": " + pyJSONQuote(port) + ",\n")
	payload.WriteString("                \"transport_proto\": \"udp\"\n")
	payload.WriteString("            }\n")
	payload.WriteString("        }\n")
	payload.WriteString("    ],\n")
	payload.WriteString("    \"defaultContainer\": \"amnezia-awg\",\n")
	payload.WriteString("    \"description\": " + pyJSONQuote(desc) + ",\n")
	payload.WriteString("    \"dns1\": \"1.1.1.1\",\n")
	payload.WriteString("    \"dns2\": \"8.8.8.8\",\n")
	payload.WriteString("    \"hostName\": " + pyJSONQuote(host) + "\n")
	payload.WriteString("}")

	jsonBytes := []byte(payload.String())
	var zbuf bytes.Buffer
	zw := zlibPool.Get().(*zlib.Writer)
	zw.Reset(&zbuf)
	_, _ = zw.Write(jsonBytes)
	_ = zw.Close()
	zlibPool.Put(zw)

	comp := zbuf.Bytes()
	out := make([]byte, 4+len(comp))
	binary.BigEndian.PutUint32(out[:4], uint32(len(jsonBytes)))
	copy(out[4:], comp)
	return "vpn://" + base64.RawURLEncoding.EncodeToString(out)
}

// GenerateQRBase64 returns a "data:image/png;base64,..." QR code URI.
func GenerateQRBase64(text string) string {
	if text == "" {
		return ""
	}
	png, err := qrcode.Encode(text, qrcode.Low, 256)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
}

func ExtractAWGParams(awgConf string) []string {
	skip := map[string]bool{
		"address": true, "listenport": true, "privatekey": true,
		"saveconfig": true, "table": true, "postup": true,
		"postdown": true, "preup": true, "predown": true,
	}
	var lines []string
	inIface := false
	for _, rawLine := range strings.Split(strings.ReplaceAll(awgConf, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if strings.EqualFold(line, "[interface]") {
				inIface = true
				continue
			}
			break
		}
		if inIface && !strings.HasPrefix(line, "#") {
			if k, v, ok := strings.Cut(line, "="); ok {
				kc := strings.ToLower(strings.TrimSpace(k))
				if !skip[kc] {
					lines = append(lines, strings.TrimSpace(k)+" = "+strings.TrimSpace(v))
				}
			}
		}
	}
	return lines
}

func BuildClientConf(clientIP, clientPrivKey, awgConf, serverPubKey, serverHost, seHost, dns, psk string) string {
	if dns == "" {
		dns = "1.1.1.1, 8.8.8.8"
	}
	host := CleanHost(serverHost, seHost)
	listenPort := "51820"
	if m := listenPortRe.FindStringSubmatch(awgConf); len(m) == 2 {
		listenPort = m[1]
	}
	obfBlock := strings.Join(ExtractAWGParams(awgConf), "\n")
	pskVal := psk
	if pskVal == "" {
		if m := pskRe.FindStringSubmatch(awgConf); len(m) == 2 {
			pskVal = m[1]
		}
	}
	pskLine := ""
	if pskVal != "" {
		pskLine = "PresharedKey = " + pskVal + "\n"
	}
	return fmt.Sprintf("[Interface]\nAddress = %s/32\nPrivateKey = %s\nDNS = %s\nMTU = 1280\n%s\n\n[Peer]\nPublicKey = %s\n%sEndpoint = %s:%s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n",
		clientIP, clientPrivKey, dns, obfBlock, serverPubKey, pskLine, host, listenPort)
}

func SaveConfToFile(dataDir, ip, alias, confText, server string, nodes []config.NodeSpec) string {
	confDir := filepath.Join(dataDir, "configs")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		return ""
	}
	safeAlias := strings.Trim(safeAliasRe.ReplaceAllString(alias, "_"), "_")
	if safeAlias == "" {
		safeAlias = "client"
	}
	tag := ServerTag(server, nodes)
	fname := fmt.Sprintf("%s_%s.conf", ip, safeAlias)
	if tag != "" {
		fname = fmt.Sprintf("%s_%s_%s.conf", ip, safeAlias, tag)
	}
	fp := filepath.Join(confDir, fname)
	if err := os.WriteFile(fp, []byte(confText), 0o600); err != nil {
		return ""
	}
	_ = os.Chmod(fp, 0o600)
	return fp
}

func DeleteConfFiles(dataDir, ip, server string, nodes []config.NodeSpec) {
	confDir := filepath.Join(dataDir, "configs")
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return
	}
	tag := ServerTag(server, nodes)
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ip+"_") && (strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".vpn")) {
			if tag != "" && !strings.HasSuffix(name, "_"+tag+".conf") && !strings.HasSuffix(name, "_"+tag+".vpn") {
				continue
			}
			_ = os.Remove(filepath.Join(confDir, name))
		}
	}
}

func round1(v float64) float64 {
	return math.Round(v*10.0) / 10.0
}

func round2(v float64) float64 {
	return math.Round(v*100.0) / 100.0
}

func parseFloatSafe(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	default:
		return 0
	}
}

func parseInt64Safe(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case uint64:
		return int64(x)
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n
	default:
		return 0
	}
}
