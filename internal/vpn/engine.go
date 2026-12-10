package vpn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

type ExecResult struct {
	ReturnCode int
	Stdout     string
	Stderr     string
}

type PeerStat struct {
	IP          string `json:"ip"`
	ServerAlias string `json:"server_alias"`
	DBAlias     string `json:"db_alias"`
	SpeedLimit  string `json:"speed_limit"`
	LastSeen    string `json:"last_seen"`
	HandshakeTS int64  `json:"handshake_ts"`
	Endpoint    string `json:"endpoint"`
	OnlineEmoji string `json:"online_emoji"`
	Downloaded  string `json:"downloaded"`
	Uploaded    string `json:"uploaded"`
	TotalBytes  int64  `json:"total_bytes"`
	RawRX       int64  `json:"raw_rx"`
	RawTX       int64  `json:"raw_tx"`
	TGUserID    any    `json:"tg_user_id"`
	PaidUntil   string `json:"paid_until"`
}

type ActiveClient struct {
	Name        string  `json:"name"`
	IP          string  `json:"ip"`
	ServerAlias string  `json:"server_alias"`
	UpKB        float64 `json:"up_kb"`
	DnKB        float64 `json:"dn_kb"`
	IntervalSec float64 `json:"interval_sec"`
	TotalKB     float64 `json:"total_kb"`
	LastSeenSec int64   `json:"last_seen_sec"`
}

type speedSample struct {
	rx int64
	tx int64
	ts float64
}

// Engine coordinates VPN operations, mTLS Node-Agent requests, QoS, and telemetry caches.
type Engine struct {
	Cfg   *config.Config
	Store *db.Store

	// Test hooks
	MockVPNStats func() []PeerStat
	CmdRunner    func(ctx context.Context, argv []string) (*ExecResult, error)

	mtlsOnce   sync.Once
	mtlsClient *http.Client

	statsMu      sync.Mutex
	statsCache   []PeerStat
	statsCacheTS time.Time

	namesMu    sync.Mutex
	namesCache map[string]struct {
		data    map[string]string
		expires time.Time
	}

	cpuMu   sync.Mutex
	hasCPU  bool
	prevTot uint64
	prevIdl uint64

	monMu      sync.Mutex
	monCache   map[string]map[string]any
	monCacheTS map[string]time.Time

	activeMu       sync.Mutex
	activeNow      []ActiveClient
	samples        map[string]speedSample
	samplerStarted bool
}

func NewEngine(cfg *config.Config, store *db.Store) *Engine {
	_ = os.MkdirAll(filepath.Join(cfg.DataDir, "ssh_ctl"), 0o700)
	return &Engine{
		Cfg:   cfg,
		Store: store,
		namesCache: make(map[string]struct {
			data    map[string]string
			expires time.Time
		}),
		monCache:   make(map[string]map[string]any),
		monCacheTS: make(map[string]time.Time),
		samples:    make(map[string]speedSample),
	}
}

func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (e *Engine) sshBaseOpts() []string {
	home, _ := os.UserHomeDir()
	ctlDir := filepath.Join(e.Cfg.DataDir, "ssh_ctl")
	return []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + filepath.Join(home, ".ssh", "known_hosts"),
		"-o", "BatchMode=yes",
		"-o", "ControlMaster=auto",
		"-o", "ControlPath=" + ctlDir + "/%h_%p_%r",
		"-o", "ControlPersist=600",
		"-o", "ConnectTimeout=8",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=3",
	}
}

func (e *Engine) execArgv(timeout time.Duration, argv []string) *ExecResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if e.CmdRunner != nil {
		res, err := e.CmdRunner(ctx, argv)
		if err != nil {
			return nil
		}
		return res
	}
	if len(argv) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	rc := 0
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rc = ee.ExitCode()
		} else {
			return nil
		}
	}
	return &ExecResult{
		ReturnCode: rc,
		Stdout:     out.String(),
		Stderr:     errBuf.String(),
	}
}

func fileOK(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func (e *Engine) HasAgent(node *config.NodeSpec) bool {
	if node == nil || strings.TrimSpace(node.AgentURL) == "" {
		return false
	}
	ca := strings.TrimSpace(e.Cfg.NodeAgentCA)
	cert := strings.TrimSpace(e.Cfg.NodeAgentCert)
	key := strings.TrimSpace(e.Cfg.NodeAgentKey)
	return fileOK(ca) && fileOK(cert) && fileOK(key)
}

func (e *Engine) getMTLSClient() *http.Client {
	e.mtlsOnce.Do(func() {
		caPEM, err1 := os.ReadFile(strings.TrimSpace(e.Cfg.NodeAgentCA))
		pair, err2 := tls.LoadX509KeyPair(strings.TrimSpace(e.Cfg.NodeAgentCert), strings.TrimSpace(e.Cfg.NodeAgentKey))
		if err1 != nil || err2 != nil {
			return
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return
		}
		dialer := &net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, addr)
				if err == nil {
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
				}
				return conn, err
			},
			TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      pool,
				Certificates: []tls.Certificate{pair},
			},
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     120 * time.Second,
		}
		e.mtlsClient = &http.Client{Transport: tr}
	})
	return e.mtlsClient
}

func (e *Engine) AgentRequest(node *config.NodeSpec, method, path string, payload map[string]any, timeout time.Duration) map[string]any {
	if !e.HasAgent(node) {
		return nil
	}
	cli := e.getMTLSClient()
	if cli == nil {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(node.AgentURL), "/")
	fullURL := base + path

	var rawBody []byte
	if payload != nil {
		rawBody, _ = json.Marshal(payload)
	}

	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		var bodyReader *bytes.Reader
		var req *http.Request
		var err error
		if rawBody != nil {
			bodyReader = bytes.NewReader(rawBody)
			req, err = http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
			}
		} else {
			req, err = http.NewRequestWithContext(ctx, method, fullURL, nil)
		}
		if err != nil {
			cancel()
			return nil
		}
		resp, err := cli.Do(req)
		if err != nil {
			cancel()
			if attempt == 0 {
				continue
			}
			return nil
		}
		var out map[string]any
		decErr := json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 500 && attempt == 0 {
			continue
		}
		if decErr != nil {
			return nil
		}
		return out
	}
	return nil
}

func (e *Engine) runVPNCmdViaAgent(node *config.NodeSpec, cmdList []string, timeout time.Duration) *ExecResult {
	container := node.Name
	if container == "" {
		container = "amnezia-awg2"
	}
	var payload map[string]any
	switch {
	case len(cmdList) == 4 && (cmdList[0] == "awg" || cmdList[0] == "wg") && cmdList[1] == "show" && cmdList[2] == "all" && cmdList[3] == "dump":
		payload = map[string]any{"op": "show_all_dump", "container": container, "wg_cmd": cmdList[0]}
	case len(cmdList) == 4 && (cmdList[0] == "awg" || cmdList[0] == "wg") && cmdList[1] == "show" && cmdList[3] == "dump":
		payload = map[string]any{"op": "show_dump", "container": container, "wg_cmd": cmdList[0], "iface": cmdList[2]}
	case len(cmdList) == 4 && (cmdList[0] == "awg" || cmdList[0] == "wg") && cmdList[1] == "show" && cmdList[3] == "allowed-ips":
		payload = map[string]any{"op": "show_allowed_ips", "container": container, "wg_cmd": cmdList[0], "iface": cmdList[2]}
	case len(cmdList) == 2 && cmdList[0] == "cat" && cmdList[1] == "/opt/amnezia/awg/clientsTable":
		payload = map[string]any{"op": "read_clients_table", "container": container}
	case len(cmdList) == 6 && (cmdList[0] == "awg" || cmdList[0] == "wg") && cmdList[1] == "set" && cmdList[3] == "peer" && cmdList[5] == "remove":
		payload = map[string]any{"op": "remove_peer", "container": container, "wg_cmd": cmdList[0], "iface": cmdList[2], "pubkey": cmdList[4]}
	case len(cmdList) == 3 && (cmdList[0] == "awg-quick" || cmdList[0] == "wg-quick") && cmdList[1] == "save":
		wg := strings.Split(cmdList[0], "-")[0]
		payload = map[string]any{"op": "quick_save", "container": container, "wg_cmd": wg, "iface": cmdList[2]}
	case len(cmdList) == 5 && cmdList[0] == "tc" && cmdList[1] == "qdisc" && cmdList[2] == "show" && cmdList[3] == "dev":
		payload = map[string]any{"op": "tc_qdisc_show", "container": container, "iface": cmdList[4]}
	default:
		return nil
	}

	res := e.AgentRequest(node, http.MethodPost, "/vpn-op", payload, timeout)
	if res == nil {
		return nil
	}
	rc := 1
	if ok, _ := res["ok"].(bool); ok {
		rc = 0
	}
	if v, exists := res["returncode"]; exists {
		rc = int(parseInt64Safe(v))
	}
	stdout, _ := res["stdout"].(string)
	stderr, _ := res["stderr"].(string)
	return &ExecResult{ReturnCode: rc, Stdout: stdout, Stderr: stderr}
}

func (e *Engine) RunVPNCmd(node *config.NodeSpec, cmdList []string, timeout time.Duration) *ExecResult {
	if node == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if node.Host == "local" {
		argv := append([]string{"docker", "exec", node.Name}, cmdList...)
		return e.execArgv(timeout, argv)
	}
	if e.HasAgent(node) {
		if r := e.runVPNCmdViaAgent(node, cmdList, timeout); r != nil {
			return r
		}
	}
	escaped := make([]string, 0, len(cmdList)+4)
	escaped = append(escaped, "sudo", "docker", "exec", ShellQuote(node.Name))
	for _, a := range cmdList {
		escaped = append(escaped, ShellQuote(a))
	}
	remTimeout := int(timeout.Seconds()) - 2
	if remTimeout < 5 {
		remTimeout = 5
	}
	remoteCmd := fmt.Sprintf("timeout %d %s", remTimeout, strings.Join(escaped, " "))
	user := node.User
	if user == "" {
		user = "root"
	}
	dest := node.Host
	if !strings.Contains(dest, "@") {
		dest = user + "@" + dest
	}
	argv := append([]string{"ssh"}, e.sshBaseOpts()...)
	argv = append(argv, "-p", node.PortStr(), dest, remoteCmd)
	return e.execArgv(timeout, argv)
}

func (e *Engine) RunSSHCmd(host, port, remoteCmd string, timeout time.Duration, user string) (string, bool) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	remTimeout := int(timeout.Seconds()) - 2
	if remTimeout < 5 {
		remTimeout = 5
	}
	if user == "" {
		user = "root"
	}
	dest := host
	if !strings.Contains(dest, "@") {
		dest = user + "@" + dest
	}
	if port == "" {
		port = "22"
	}
	safeCmd := fmt.Sprintf("timeout %d sh -c %s", remTimeout, ShellQuote(remoteCmd))
	argv := append([]string{"ssh"}, e.sshBaseOpts()...)
	argv = append(argv, "-p", port, dest, safeCmd)
	res := e.execArgv(timeout, argv)
	if res != nil && res.ReturnCode == 0 {
		return strings.TrimSpace(res.Stdout), true
	}
	return "", false
}

// ResolveTargetNode resolves a VPN node by exact alias or RU/SE tag without false fallback when multiple nodes exist.
func ResolveTargetNode(nodes []config.NodeSpec, serverAlias string) *config.NodeSpec {
	if len(nodes) == 0 {
		return nil
	}
	if serverAlias != "" {
		for i := range nodes {
			if nodes[i].Alias == serverAlias {
				return &nodes[i]
			}
		}
		upper := strings.ToUpper(serverAlias)
		for _, tag := range []string{"RU", "SE"} {
			if strings.Contains(upper, tag) {
				for i := range nodes {
					if strings.Contains(strings.ToUpper(nodes[i].Alias), tag) {
						return &nodes[i]
					}
				}
			}
		}
		if len(nodes) == 1 {
			return &nodes[0]
		}
		return nil
	}
	return &nodes[0]
}

// ApplyLimit applies or removes HTB egress + ingress police QoS shaping for a VPN peer IP.
func (e *Engine) ApplyLimit(ip, speed, serverAlias string) bool {
	if !ValidateVPNIP(ip, e.Cfg.VPNSubnet) {
		return false
	}
	if !e.Cfg.AllowedSpeeds[speed] {
		return false
	}
	target := ResolveTargetNode(e.Cfg.Nodes, serverAlias)
	if target == nil {
		return false
	}
	rawIface := target.Iface
	if !IfaceRe.MatchString(rawIface) {
		return false
	}
	classID, err := GetClassID(ip)
	if err != nil {
		return false
	}
	parts := strings.Split(ip, ".")
	var hexParts [4]int
	for i := 0; i < 4 && i < len(parts); i++ {
		hexParts[i], _ = strconv.Atoi(parts[i])
	}
	hexIP := fmt.Sprintf("%02x%02x%02x%02x", hexParts[0], hexParts[1], hexParts[2], hexParts[3])
	ingressPrio, _ := strconv.ParseInt(classID, 16, 64)
	iface := ShellQuote(rawIface)

	var cmdStr string
	if speed != "max" {
		rate := speed + "mbit"
		burst := "500k"
		if speed == "punish" {
			rate = "1kbit"
			burst = "16k"
		}
		egress := fmt.Sprintf(
			"if ! tc qdisc show dev %s | grep -q htb; then "+
				"tc qdisc add dev %s root handle 1: htb default 9999 r2q 100 2>/dev/null || true; "+
				"fi; "+
				"tc class replace dev %s parent 1: classid 1:1 htb rate 1000mbit burst 500k cburst 500k quantum 200000 2>/dev/null || true; "+
				"tc class replace dev %s parent 1:1 classid 1:9999 htb rate 1000mbit ceil 1000mbit burst 500k cburst 500k quantum 200000 2>/dev/null || true; "+
				"tc class replace dev %s parent 1:1 classid 1:%s htb rate %s ceil %s burst %s cburst %s quantum 25000; "+
				"if ! tc filter show dev %s 2>/dev/null | grep -q %s; then "+
				"tc filter add dev %s protocol ip parent 1:0 prio 1 u32 match ip dst %s/32 flowid 1:%s; "+
				"fi",
			iface, iface, iface, iface, iface, classID, rate, rate, burst, burst, iface, hexIP, iface, ip, classID,
		)
		ingress := fmt.Sprintf(
			"tc qdisc add dev %s handle ffff: ingress 2>/dev/null || true; "+
				"tc filter del dev %s parent ffff: protocol ip prio %d 2>/dev/null || true; "+
				"tc filter add dev %s parent ffff: protocol ip prio %d u32 match ip src %s/32 "+
				"police rate %s burst %s mtu 64k drop",
			iface, iface, ingressPrio, iface, ingressPrio, ip, rate, burst,
		)
		cmdStr = egress + "; " + ingress
	} else {
		cmdStr = fmt.Sprintf(
			"tc filter del dev %s protocol ip parent 1:0 prio 1 u32 match ip dst %s/32 2>/dev/null || true; "+
				"tc class del dev %s classid 1:%s 2>/dev/null || true; "+
				"tc filter del dev %s parent ffff: protocol ip prio %d 2>/dev/null || true",
			iface, ip, iface, classID, iface, ingressPrio,
		)
	}

	if target.Host == "local" {
		e.RunVPNCmd(target, []string{"sh", "-c", cmdStr}, 15*time.Second)
		return true
	}
	if e.HasAgent(target) {
		res := e.AgentRequest(target, http.MethodPost, "/vpn-op", map[string]any{
			"op":        "tc_apply",
			"container": target.Name,
			"iface":     rawIface,
			"ip":        ip,
			"speed":     speed,
		}, 15*time.Second)
		ok, _ := res["ok"].(bool)
		return ok
	}
	_, _ = e.RunSSHCmd(target.Host, target.PortStr(), "sudo sh -c "+ShellQuote(cmdStr), 15*time.Second, target.User)
	return true
}

func (e *Engine) AutoApplyQoS() {
	if e.Store == nil {
		return
	}
	users, err := e.Store.GetAllUsers()
	if err != nil {
		return
	}
	defServer := ""
	if len(e.Cfg.Nodes) > 0 {
		defServer = e.Cfg.Nodes[0].Alias
	}
	for ip, u := range users {
		spd := u.SpeedLimit
		if spd == "" {
			spd = "max"
		}
		proto := u.Protocol
		if proto == "" {
			proto = defServer
		}
		if spd != "max" && ValidateVPNIP(ip, e.Cfg.VPNSubnet) && proto != "" {
			e.ApplyLimit(ip, spd, proto)
		}
	}
}

func (e *Engine) CheckAndRestoreQoS() {
	if e.Store == nil {
		return
	}
	users, err := e.Store.GetAllUsers()
	if err != nil {
		return
	}
	need := make(map[string]bool)
	for _, u := range users {
		if u.SpeedLimit != "" && u.SpeedLimit != "max" && u.Protocol != "" {
			need[u.Protocol] = true
		}
	}
	for i := range e.Cfg.Nodes {
		n := &e.Cfg.Nodes[i]
		if !need[n.Alias] {
			continue
		}
		res := e.RunVPNCmd(n, []string{"tc", "qdisc", "show", "dev", n.Iface}, 15*time.Second)
		if res != nil && res.ReturnCode == 0 && !strings.Contains(res.Stdout, "htb") {
			e.AutoApplyQoS()
			break
		}
	}
}

func (e *Engine) InvalidateStatsCache() {
	e.statsMu.Lock()
	e.statsCache = nil
	e.statsCacheTS = time.Time{}
	e.statsMu.Unlock()
}

func (e *Engine) getAmneziaClientNames(node *config.NodeSpec) map[string]string {
	cName := node.Name
	if cName == "" {
		cName = "amnezia-awg2"
	}
	now := time.Now()
	e.namesMu.Lock()
	if cached, ok := e.namesCache[cName]; ok && now.Before(cached.expires) {
		e.namesMu.Unlock()
		return cached.data
	}
	e.namesMu.Unlock()

	names := make(map[string]string)
	res := e.RunVPNCmd(node, []string{"cat", "/opt/amnezia/awg/clientsTable"}, 8*time.Second)
	if res != nil && res.ReturnCode == 0 && res.Stdout != "" {
		var items []struct {
			ClientID string `json:"clientId"`
			UserData struct {
				ClientName string `json:"clientName"`
				AllowedIPs string `json:"allowed_ips"`
			} `json:"userData"`
		}
		if json.Unmarshal([]byte(res.Stdout), &items) == nil {
			for _, it := range items {
				name := strings.TrimSpace(it.UserData.ClientName)
				if name == "" {
					continue
				}
				cid := strings.TrimSpace(it.ClientID)
				ip, _, _ := strings.Cut(it.UserData.AllowedIPs, "/")
				ip = strings.TrimSpace(ip)
				if cid != "" {
					names[cid] = name
				}
				if ip != "" {
					names[ip] = name
				}
			}
		}
	}

	e.namesMu.Lock()
	e.namesCache[cName] = struct {
		data    map[string]string
		expires time.Time
	}{data: names, expires: now.Add(60 * time.Second)}
	e.namesMu.Unlock()
	return names
}

func wgBinary(n *config.NodeSpec) string {
	if n.WGCmd != "" {
		return n.WGCmd
	}
	return "awg"
}

func (e *Engine) pollContainer(node *config.NodeSpec, dbUsers map[string]db.UserRecord) ([]PeerStat, [][2]string) {
	var entries []PeerStat
	var newUsers [][2]string
	amneziaNames := e.getAmneziaClientNames(node)
	res := e.RunVPNCmd(node, []string{wgBinary(node), "show", "all", "dump"}, 12*time.Second)
	if res == nil || res.ReturnCode != 0 {
		return entries, newUsers
	}

	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) < 8 || parts[4] == "(none)" {
			continue
		}
		ip, _, _ := strings.Cut(parts[4], "/")
		if !ValidateVPNIP(ip, e.Cfg.VPNSubnet) {
			continue
		}
		hs, _ := strconv.ParseInt(parts[5], 10, 64)
		rx, _ := strconv.ParseInt(parts[6], 10, 64)
		tx, _ := strconv.ParseInt(parts[7], 10, 64)
		endpoint := parts[3]
		if endpoint == "" {
			endpoint = "(none)"
		}
		pkey := parts[1]
		nameFromAmn := amneziaNames[pkey]
		if nameFromAmn == "" {
			nameFromAmn = amneziaNames[ip]
		}

		u, exists := dbUsers[ip]
		if !exists {
			initAlias := nameFromAmn
			if initAlias == "" {
				initAlias = "Новый пользователь"
			}
			newUsers = append(newUsers, [2]string{ip, node.Alias})
			u = db.UserRecord{IPAddress: ip, Alias: initAlias, SpeedLimit: "max", Protocol: node.Alias}
			if e.Store != nil {
				_, _ = e.Store.UpdateUserField(ip, "alias", initAlias)
				_, _ = e.Store.UpdateUserField(ip, "protocol", node.Alias)
			}
		} else {
			if u.Protocol == "" && e.Store != nil {
				_, _ = e.Store.UpdateUserField(ip, "protocol", node.Alias)
				u.Protocol = node.Alias
			}
			if nameFromAmn != "" && (u.Alias == "" || u.Alias == "Новый пользователь") && e.Store != nil {
				_, _ = e.Store.UpdateUserField(ip, "alias", nameFromAmn)
				u.Alias = nameFromAmn
			}
		}

		lastSeen := "Никогда"
		if hs > 0 {
			lastSeen = time.Unix(hs, 0).Format("02.01 15:04")
		}
		var tgVal any = ""
		if u.TGUserID != nil {
			tgVal = *u.TGUserID
		}
		spd := u.SpeedLimit
		if spd == "" {
			spd = "max"
		}
		entries = append(entries, PeerStat{
			IP:          ip,
			ServerAlias: node.Alias,
			DBAlias:     u.Alias,
			SpeedLimit:  spd,
			LastSeen:    lastSeen,
			HandshakeTS: hs,
			Endpoint:    endpoint,
			OnlineEmoji: GetOnlineEmoji(hs),
			Downloaded:  FormatBytes(float64(tx)),
			Uploaded:    FormatBytes(float64(rx)),
			TotalBytes:  rx + tx,
			RawRX:       rx,
			RawTX:       tx,
			TGUserID:    tgVal,
			PaidUntil:   u.PaidUntil,
		})
	}
	return entries, newUsers
}

func (e *Engine) GetVPNStats(force bool) []PeerStat {
	if e.MockVPNStats != nil {
		return e.MockVPNStats()
	}
	e.statsMu.Lock()
	if !force && e.statsCache != nil && time.Since(e.statsCacheTS) < 30*time.Second {
		cached := make([]PeerStat, len(e.statsCache))
		copy(cached, e.statsCache)
		e.statsMu.Unlock()
		return cached
	}
	e.statsMu.Unlock()

	dbUsers := map[string]db.UserRecord{}
	if e.Store != nil {
		if m, err := e.Store.GetAllUsers(); err == nil {
			dbUsers = m
		}
	}

	type pollRes struct {
		entries  []PeerStat
		newUsers [][2]string
	}
	resCh := make(chan pollRes, len(e.Cfg.Nodes))
	var wg sync.WaitGroup
	for i := range e.Cfg.Nodes {
		n := e.Cfg.Nodes[i]
		wg.Add(1)
		go func(node config.NodeSpec) {
			defer wg.Done()
			en, nu := e.pollContainer(&node, dbUsers)
			resCh <- pollRes{entries: en, newUsers: nu}
		}(n)
	}
	wg.Wait()
	close(resCh)

	var stats []PeerStat
	var newUsers [][2]string
	for r := range resCh {
		stats = append(stats, r.entries...)
		newUsers = append(newUsers, r.newUsers...)
	}
	if len(newUsers) > 0 && e.Store != nil {
		_ = e.Store.UpsertUsersBatch(newUsers)
	}

	e.statsMu.Lock()
	responded := make(map[string]bool)
	for _, s := range stats {
		responded[s.ServerAlias] = true
	}
	for _, old := range e.statsCache {
		if !responded[old.ServerAlias] {
			stats = append(stats, old)
		}
	}
	sort.Slice(stats, func(i, j int) bool { return stats[i].TotalBytes > stats[j].TotalBytes })
	if stats == nil {
		stats = []PeerStat{}
	}
	e.statsCache = stats
	e.statsCacheTS = time.Now()
	out := make([]PeerStat, len(stats))
	copy(out, stats)
	e.statsMu.Unlock()
	return out
}

func (e *Engine) DeletePeer(ip, serverAlias string) bool {
	var targets []config.NodeSpec
	if serverAlias != "" {
		for _, c := range e.Cfg.Nodes {
			if c.Alias == serverAlias || strings.Contains(c.Alias, serverAlias) || strings.Contains(serverAlias, c.Alias) {
				targets = append(targets, c)
				break
			}
		}
	}
	if len(targets) == 0 {
		targets = append(targets, e.Cfg.Nodes...)
	}

	deletedAny := false
	for i := range targets {
		t := &targets[i]
		wg := wgBinary(t)
		iface := t.Iface
		if iface == "" {
			iface = "awg0"
		}
		res := e.RunVPNCmd(t, []string{wg, "show", iface, "dump"}, 12*time.Second)
		if res == nil || res.Stdout == "" {
			continue
		}
		var pubKey string
		for _, line := range strings.Split(res.Stdout, "\n") {
			if strings.Contains(line, ip+"/32") {
				pubKey = strings.Split(line, "\t")[0]
				break
			}
		}
		if pubKey != "" {
			e.RunVPNCmd(t, []string{wg, "set", iface, "peer", pubKey, "remove"}, 10*time.Second)
			e.RunVPNCmd(t, []string{wg + "-quick", "save", iface}, 10*time.Second)
			deletedAny = true
		}
	}
	e.InvalidateStatsCache()
	return deletedAny
}

func (e *Engine) SyncDBWithVPNPeers() map[string]any {
	currentDB := map[string]db.UserRecord{}
	if e.Store != nil {
		if m, err := e.Store.GetAllUsers(); err == nil {
			currentDB = m
		}
	}
	activeIPs := make(map[string]string)
	okServers := make(map[string]bool)

	for i := range e.Cfg.Nodes {
		t := &e.Cfg.Nodes[i]
		res := e.RunVPNCmd(t, []string{wgBinary(t), "show", t.Iface, "allowed-ips"}, 15*time.Second)
		if res != nil && res.ReturnCode == 0 && res.Stdout != "" {
			okServers[t.Alias] = true
			for _, line := range strings.Split(res.Stdout, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					peerIP, _, _ := strings.Cut(fields[1], "/")
					if ValidateVPNIP(peerIP, e.Cfg.VPNSubnet) {
						activeIPs[peerIP] = t.Alias
					}
				}
			}
		}
	}

	added := 0
	cleaned := 0
	if e.Store != nil {
		for ip, srvAlias := range activeIPs {
			u, exists := currentDB[ip]
			if !exists {
				octs := strings.Split(ip, ".")
				lastOct := octs[len(octs)-1]
				_ = e.Store.InsertNewPeerUser(ip, "Абонент "+lastOct, srvAlias)
				added++
			} else if u.Protocol == "" {
				_, _ = e.Store.UpdateUserField(ip, "protocol", srvAlias)
			}
		}
		for ip, u := range currentDB {
			if !okServers[u.Protocol] {
				continue
			}
			if _, active := activeIPs[ip]; !active {
				if !strings.HasSuffix(ip, ".0") && !strings.HasSuffix(ip, ".255") {
					_ = e.Store.DeleteUser(ip)
					cleaned++
				}
			}
		}
	}
	return map[string]any{
		"ok":           true,
		"added":        added,
		"cleaned":      cleaned,
		"total_active": len(activeIPs),
	}
}

func readProcCPUPair() (uint64, uint64, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return 0, 0, errors.New("short /proc/stat")
	}
	var vals []uint64
	var sum uint64
	for _, f := range fields[1:] {
		if n, err := strconv.ParseUint(f, 10, 64); err == nil {
			vals = append(vals, n)
			sum += n
		}
	}
	if len(vals) < 4 {
		return 0, 0, errors.New("invalid /proc/stat")
	}
	idle := vals[3]
	if len(vals) > 4 {
		idle += vals[4]
	}
	return sum, idle, nil
}

// GetLocalMetrics collects local Linux host telemetry directly from /proc and statfs("/") without external binaries.
func (e *Engine) GetLocalMetrics() map[string]any {
	e.cpuMu.Lock()
	var t1, i1, t2, i2 uint64
	if !e.hasCPU {
		t1, i1, _ = readProcCPUPair()
		time.Sleep(40 * time.Millisecond)
		t2, i2, _ = readProcCPUPair()
	} else {
		t1, i1 = e.prevTot, e.prevIdl
		t2, i2, _ = readProcCPUPair()
	}
	e.prevTot, e.prevIdl, e.hasCPU = t2, i2, true
	e.cpuMu.Unlock()

	dt := 1.0
	if t2 > t1 {
		dt = float64(t2 - t1)
	}
	di := 0.0
	if i2 > i1 {
		di = float64(i2 - i1)
	}
	cpuPct := round1((1.0 - di/dt) * 100.0)

	var memTotalKB, memAvailKB, memFreeKB uint64
	var hasAvail bool
	if mdata, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(mdata), "\n") {
			k, rest, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				continue
			}
			val, _ := strconv.ParseUint(fields[0], 10, 64)
			switch strings.TrimSpace(k) {
			case "MemTotal":
				memTotalKB = val
			case "MemAvailable":
				memAvailKB = val
				hasAvail = true
			case "MemFree":
				memFreeKB = val
			}
		}
	}
	if !hasAvail {
		memAvailKB = memFreeKB
	}
	var memUsedKB uint64
	if memTotalKB > memAvailKB {
		memUsedKB = memTotalKB - memAvailKB
	}
	ramUsed := round1(float64(memUsedKB) / (1024 * 1024))
	ramTotal := round1(float64(memTotalKB) / (1024 * 1024))
	ramPct := 0.0
	if memTotalKB > 0 {
		ramPct = round1(float64(memUsedKB) / float64(memTotalKB) * 100.0)
	}

	uptimeStr := "0ч 0м"
	if udata, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(udata)); len(fields) > 0 {
			if sec, err := strconv.ParseFloat(fields[0], 64); err == nil {
				h := int(sec) / 3600
				m := (int(sec) % 3600) / 60
				if h >= 24 {
					uptimeStr = fmt.Sprintf("%dд %dч %dм", h/24, h%24, m)
				} else {
					uptimeStr = fmt.Sprintf("%dч %dм", h, m)
				}
			}
		}
	}

	var netRecv, netSent int64
	if ndata, err := os.ReadFile("/proc/net/dev"); err == nil {
		for idx, line := range strings.Split(string(ndata), "\n") {
			if idx < 2 {
				continue
			}
			iface, rest, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			iface = strings.TrimSpace(iface)
			cols := strings.Fields(rest)
			if len(cols) < 10 || iface == "lo" {
				continue
			}
			rx, _ := strconv.ParseInt(cols[0], 10, 64)
			tx, _ := strconv.ParseInt(cols[8], 10, 64)
			if iface == "eth0" {
				netRecv, netSent = rx, tx
				break
			}
			netRecv += rx
			netSent += tx
		}
	}

	var diskPct, diskUsed, diskTotal float64
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		bsize := uint64(st.Frsize)
		if bsize == 0 {
			bsize = uint64(st.Bsize)
		}
		totalB := st.Blocks * bsize
		usedB := (st.Blocks - st.Bavail) * bsize
		const gib = 1024.0 * 1024.0 * 1024.0
		diskUsed = round1(float64(usedB) / gib)
		diskTotal = round1(float64(totalB) / gib)
		if totalB > 0 {
			diskPct = round1(float64(usedB) / float64(totalB) * 100.0)
		}
	}

	return map[string]any{
		"cpu":        cpuPct,
		"ram":        ramPct,
		"ram_used":   ramUsed,
		"ram_total":  ramTotal,
		"disk":       diskPct,
		"disk_used":  diskUsed,
		"disk_total": diskTotal,
		"uptime":     uptimeStr,
		"net_recv":   netRecv,
		"net_sent":   netSent,
	}
}

func (e *Engine) GetNodeMetrics(node *config.NodeSpec) map[string]any {
	if node == nil {
		return nil
	}
	if node.Host == "local" {
		m := e.GetLocalMetrics()
		m["cpu"] = fmt.Sprintf("%.1f", parseFloatSafe(m["cpu"]))
		return m
	}
	if e.HasAgent(node) {
		res := e.AgentRequest(node, http.MethodGet, "/metrics", nil, 6*time.Second)
		if res != nil {
			if ok, _ := res["ok"].(bool); ok {
				if m, ok := res["metrics"].(map[string]any); ok {
					return m
				}
			}
		}
		return nil
	}

	remoteCmd := "echo " +
		"$(top -bn1 | grep 'Cpu(s)' | awk '{print $2 + $4}') " +
		"$(free | grep Mem | awk '{print $3, $2}') " +
		"$(awk '{print $1}' /proc/uptime) " +
		"$(cat /proc/net/dev | awk '/eth0:/{print $2, $10}' || cat /proc/net/dev | tail -n +3 | awk '{recv += $2; sent += $10} END {print recv, sent}') " +
		"$(df / | grep '/' | tail -1 | awk '{print $3, $2}')"

	out, ok := e.RunSSHCmd(node.Host, node.PortStr(), remoteCmd, 10*time.Second, node.User)
	if !ok || out == "" {
		return nil
	}
	data := strings.Fields(out)
	if len(data) < 8 {
		return nil
	}
	upSec, _ := strconv.ParseFloat(data[3], 64)
	h := int(upSec) / 3600
	m := (int(upSec) % 3600) / 60
	uptimeStr := fmt.Sprintf("%dч %dм", h, m)
	if h >= 24 {
		uptimeStr = fmt.Sprintf("%dд %dч %dм", h/24, h%24, m)
	}
	r1, _ := strconv.ParseFloat(data[1], 64)
	r2, _ := strconv.ParseFloat(data[2], 64)
	ramUsed := round1(r1 / (1024 * 1024))
	ramTotal := round1(r2 / (1024 * 1024))
	ramPct := 0.0
	if ramTotal > 0 {
		ramPct = round1(ramUsed / ramTotal * 100.0)
	}
	d1, _ := strconv.ParseFloat(data[6], 64)
	d2, _ := strconv.ParseFloat(data[7], 64)
	diskUsed := round1(d1 / (1024 * 1024))
	diskTotal := round1(d2 / (1024 * 1024))
	diskPct := 0.0
	if diskTotal > 0 {
		diskPct = round1(diskUsed / diskTotal * 100.0)
	}
	nr, _ := strconv.ParseInt(data[4], 10, 64)
	ns, _ := strconv.ParseInt(data[5], 10, 64)

	return map[string]any{
		"cpu":        data[0],
		"ram":        ramPct,
		"ram_used":   ramUsed,
		"ram_total":  ramTotal,
		"uptime":     uptimeStr,
		"net_recv":   nr,
		"net_sent":   ns,
		"disk":       diskPct,
		"disk_used":  diskUsed,
		"disk_total": diskTotal,
	}
}

func (e *Engine) GetNodePing(node *config.NodeSpec) []string {
	if node == nil {
		return nil
	}
	if node.Host != "local" && e.HasAgent(node) {
		res := e.AgentRequest(node, http.MethodGet, "/ping", nil, 8*time.Second)
		if res != nil {
			if list, ok := res["results"].([]any); ok {
				out := make([]string, 0, len(list))
				for _, x := range list {
					out = append(out, fmt.Sprint(x))
				}
				return out
			}
		}
		return nil
	}
	remoteCmd := `for host in 8.8.8.8 1.1.1.1 77.88.8.8 telegram.org instagram.com; do ` +
		`val=$(ping -c 1 -W 1 -q $host 2>/dev/null | awk -F'/' 'END{print $5}'); ` +
		`if [ -z "$val" ]; then echo "timeout"; else echo "$val"; fi; done`
	var output string
	if node.Host == "local" {
		if r := e.execArgv(8*time.Second, []string{"sh", "-c", remoteCmd}); r != nil {
			output = strings.TrimSpace(r.Stdout)
		}
	} else {
		output, _ = e.RunSSHCmd(node.Host, node.PortStr(), remoteCmd, 10*time.Second, node.User)
	}
	if output == "" {
		return nil
	}
	return strings.Split(output, "\n")
}

func (e *Engine) StartSpeedSampler(ctx context.Context) {
	e.activeMu.Lock()
	if e.samplerStarted {
		e.activeMu.Unlock()
		return
	}
	e.samplerStarted = true
	e.activeMu.Unlock()

	go func() {
		for {
			sleepDur := 4 * time.Second
			dbUsers := map[string]db.UserRecord{}
			if e.Store != nil {
				if m, err := e.Store.GetAllUsers(); err == nil {
					dbUsers = m
				}
			}
			nowT := float64(time.Now().UnixNano()) / 1e9
			currTrans := make(map[string][2]int64)
			var activeList []ActiveClient

			for i := range e.Cfg.Nodes {
				cont := &e.Cfg.Nodes[i]
				iface := cont.Iface
				if iface == "" {
					iface = "awg0"
				}
				res := e.RunVPNCmd(cont, []string{"awg", "show", iface, "dump"}, 5*time.Second)
				if res == nil || res.ReturnCode != 0 || res.Stdout == "" {
					continue
				}
				namesMap := e.getAmneziaClientNames(cont)
				lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
				for idx, line := range lines {
					if idx == 0 {
						continue
					}
					parts := strings.Split(line, "\t")
					if len(parts) < 8 {
						continue
					}
					pkey := parts[0]
					allowedIP, _, _ := strings.Cut(parts[3], "/")
					allowedIP = strings.TrimSpace(allowedIP)
					hs, _ := strconv.ParseInt(parts[4], 10, 64)
					rx2, _ := strconv.ParseInt(parts[5], 10, 64)
					tx2, _ := strconv.ParseInt(parts[6], 10, 64)
					currTrans[pkey] = [2]int64{rx2, tx2}

					if hs > 0 && (nowT-float64(hs)) < 180.0 {
						var drx, dtx int64
						dt := 4.0
						e.activeMu.Lock()
						if prev, ok := e.samples[pkey]; ok {
							if nowT-prev.ts > 1.0 {
								dt = nowT - prev.ts
							} else {
								dt = 1.0
							}
							if rx2 > prev.rx {
								drx = rx2 - prev.rx
							}
							if tx2 > prev.tx {
								dtx = tx2 - prev.tx
							}
						}
						e.activeMu.Unlock()

						ip := allowedIP
						if ip == "" || ip == "(none)" {
							ip = "?"
						}
						name := dbUsers[ip].Alias
						if name == "" {
							name = namesMap[pkey]
						}
						if name == "" {
							name = namesMap[ip]
						}
						if name == "" {
							name = ip
						}
						activeList = append(activeList, ActiveClient{
							Name:        name,
							IP:          ip,
							ServerAlias: cont.Alias,
							UpKB:        round1(float64(drx) / 1024.0),
							DnKB:        round1(float64(dtx) / 1024.0),
							IntervalSec: round1(dt),
							TotalKB:     round1(float64(drx+dtx) / 1024.0),
							LastSeenSec: int64(nowT) - hs,
						})
					}
				}
			}

			sort.Slice(activeList, func(i, j int) bool {
				if activeList[i].TotalKB != activeList[j].TotalKB {
					return activeList[i].TotalKB > activeList[j].TotalKB
				}
				return activeList[i].LastSeenSec < activeList[j].LastSeenSec
			})

			e.activeMu.Lock()
			for k, pair := range currTrans {
				e.samples[k] = speedSample{rx: pair[0], tx: pair[1], ts: nowT}
			}
			e.activeNow = activeList
			e.activeMu.Unlock()

			if len(activeList) == 0 {
				sleepDur = 15 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(sleepDur):
			}
		}
	}()
}

func IsRUNode(n config.NodeSpec) bool {
	u := strings.ToUpper(n.Alias)
	id := strings.ToUpper(n.ID)
	for _, w := range strings.Fields(u) {
		if w == "RU" {
			return true
		}
	}
	return strings.Contains(n.Alias, "🇷🇺") || id == "RU" || strings.Contains(id, "RU")
}

func IsSENode(n config.NodeSpec) bool {
	u := strings.ToUpper(n.Alias)
	id := strings.ToUpper(n.ID)
	for _, w := range strings.Fields(u) {
		if w == "SE" {
			return true
		}
	}
	return strings.Contains(n.Alias, "🇸🇪") || id == "SE" || strings.Contains(id, "SE")
}

func (e *Engine) GetServerMonitorData(serverIdentifier string, force bool) map[string]any {
	targetKey := strings.ToUpper(strings.TrimSpace(serverIdentifier))
	if targetKey == "" {
		targetKey = "RU"
	}
	e.monMu.Lock()
	if !force {
		if cached, ok := e.monCache[targetKey]; ok && time.Since(e.monCacheTS[targetKey]) < 3*time.Second {
			e.monMu.Unlock()
			return cached
		}
	}
	e.monMu.Unlock()

	var target *config.NodeSpec
	for i := range e.Cfg.Nodes {
		c := &e.Cfg.Nodes[i]
		cid := strings.ToUpper(c.ID)
		calias := strings.ToUpper(c.Alias)
		if targetKey == cid || targetKey == calias {
			target = c
			break
		}
		for _, w := range strings.Fields(calias) {
			if w == targetKey {
				target = c
				break
			}
		}
		if target != nil {
			break
		}
	}
	if target == nil {
		if strings.Contains(targetKey, "RU") {
			for i := range e.Cfg.Nodes {
				if IsRUNode(e.Cfg.Nodes[i]) {
					target = &e.Cfg.Nodes[i]
					break
				}
			}
		} else if strings.Contains(targetKey, "SE") {
			for i := range e.Cfg.Nodes {
				if IsSENode(e.Cfg.Nodes[i]) {
					target = &e.Cfg.Nodes[i]
					break
				}
			}
		}
	}
	if target == nil && len(e.Cfg.Nodes) > 0 {
		target = &e.Cfg.Nodes[0]
	}
	if target == nil {
		return map[string]any{"error": fmt.Sprintf("Сервер '%s' не найден", serverIdentifier)}
	}

	isLocal := target.Host == "local"
	isRU := IsRUNode(*target)
	isSE := IsSENode(*target)
	srvAlias := target.Alias

	xrayPid := "?"
	xrayOK := false
	connSW := 0

	if isLocal {
		if r := e.execArgv(3*time.Second, []string{"sh", "-c", "docker inspect -f '{{.State.Pid}}' 3x-ui 2>/dev/null || docker inspect -f '{{.State.Pid}}' xray 2>/dev/null || pgrep -f xray-linux-amd64 | head -1 || pgrep -x xray | head -1"}); r != nil {
			fields := strings.Fields(r.Stdout)
			if len(fields) > 0 && fields[0] != "0" {
				if _, err := strconv.Atoi(fields[0]); err == nil {
					xrayPid = fields[0]
					xrayOK = true
				}
			}
		}
		if r := e.execArgv(3*time.Second, []string{"ss", "-tnH", "state", "established", "(", "sport", "=", ":443", ")"}); r != nil {
			for _, l := range strings.Split(strings.TrimSpace(r.Stdout), "\n") {
				if strings.TrimSpace(l) != "" {
					connSW++
				}
			}
		}
	} else if e.HasAgent(target) {
		seArg := url.QueryEscape(strings.TrimSpace(e.Cfg.SEHost))
		if mRes := e.AgentRequest(target, http.MethodGet, "/monitor?se_host="+seArg, nil, 6*time.Second); mRes != nil {
			if ok, _ := mRes["ok"].(bool); ok {
				xrayOK, _ = mRes["xray_ok"].(bool)
				if p, ok := mRes["xray_pid"].(string); ok && p != "" {
					xrayPid = p
				}
				connSW = int(parseInt64Safe(mRes["conn_sw"]))
			}
		}
	} else {
		pidCmd := "docker inspect -f '{{.State.Pid}}' xray 2>/dev/null || docker inspect -f '{{.State.Pid}}' 3x-ui 2>/dev/null || pgrep -x xray || pgrep -f xray-linux-amd64 | head -1"
		if pidOut, ok := e.RunSSHCmd(target.Host, target.PortStr(), pidCmd, 5*time.Second, target.User); ok {
			fields := strings.Fields(pidOut)
			if len(fields) > 0 && fields[0] != "0" {
				if _, err := strconv.Atoi(fields[0]); err == nil {
					xrayPid = fields[0]
					xrayOK = true
				}
			}
		}
	}

	allStats := e.GetVPNStats(false)
	var srvPeers []PeerStat
	for _, s := range allStats {
		if s.ServerAlias == srvAlias {
			srvPeers = append(srvPeers, s)
		}
	}
	if len(srvPeers) == 0 {
		srvPeers = allStats
	}

	topTotal := make([]map[string]any, 0, len(srvPeers))
	for _, p := range srvPeers {
		topTotal = append(topTotal, map[string]any{
			"name":  p.DBAlias,
			"ip":    p.IP,
			"dn_gb": round2(float64(p.RawTX) / (1024 * 1024 * 1024)),
			"up_gb": round2(float64(p.RawRX) / (1024 * 1024 * 1024)),
		})
	}
	sort.Slice(topTotal, func(i, j int) bool {
		return parseFloatSafe(topTotal[i]["dn_gb"]) > parseFloatSafe(topTotal[j]["dn_gb"])
	})

	e.activeMu.Lock()
	var srvActive []ActiveClient
	for _, c := range e.activeNow {
		if c.ServerAlias == srvAlias {
			srvActive = append(srvActive, c)
		}
	}
	e.activeMu.Unlock()

	if len(srvActive) == 0 {
		nowSec := time.Now().Unix()
		for _, p := range srvPeers {
			if p.HandshakeTS > 0 && (nowSec-p.HandshakeTS) < 180 {
				srvActive = append(srvActive, ActiveClient{
					Name:        p.DBAlias,
					IP:          p.IP,
					ServerAlias: srvAlias,
					IntervalSec: 4.0,
					LastSeenSec: nowSec - p.HandshakeTS,
				})
			}
		}
		sort.Slice(srvActive, func(i, j int) bool { return srvActive[i].LastSeenSec < srvActive[j].LastSeenSec })
	}
	if srvActive == nil {
		srvActive = []ActiveClient{}
	}

	var events []map[string]any
	if xrayOK {
		svcName := "Xray Core"
		if isRU {
			svcName = "Xray Dokodemo Bridge"
		} else if isSE {
			svcName = "3X-UI / Xray Core"
		}
		events = append(events, map[string]any{"is_crash": false, "text": fmt.Sprintf("%s работает штатно (PID %s)", svcName, xrayPid), "ts": "сейчас"})
	} else {
		events = append(events, map[string]any{"is_crash": false, "text": "Служба Xray не активна на этой ноде", "ts": "сейчас"})
	}
	cName := target.Name
	if cName == "" {
		cName = "amnezia-awg2"
	}
	tunnelMsg := "интерфейс активен"
	if isRU {
		tunnelMsg = "туннель к SE стабилен"
	} else if isSE {
		tunnelMsg = "входящие Reality соединения активны"
	}
	events = append(events, map[string]any{"is_crash": false, "text": fmt.Sprintf("AmneziaWG (%s) активен, %s", cName, tunnelMsg), "ts": "сейчас"})

	data := map[string]any{
		"server_alias": srvAlias,
		"server_id":    target.ID,
		"is_ru":        isRU,
		"is_se":        isSE,
		"xray_ok":      xrayOK,
		"xray_pid":     xrayPid,
		"conn_sw":      connSW,
		"top_total":    topTotal,
		"active_now":   srvActive,
		"events":       events,
	}

	e.monMu.Lock()
	e.monCache[targetKey] = data
	e.monCacheTS[targetKey] = time.Now()
	e.monMu.Unlock()
	return data
}
