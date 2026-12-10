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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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

	cpuMu      sync.Mutex
	hasCPU     bool
	prevTot    uint64
	prevIdl    uint64
	lastCPUPct float64
	lastCPUTS  time.Time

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
		ifaceName := strings.TrimSuffix(filepath.Base(cmdList[2]), ".conf")
		payload = map[string]any{"op": "quick_save", "container": container, "wg_cmd": wg, "iface": ifaceName}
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
