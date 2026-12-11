// Package nodeagent implements the zero-dependency mTLS Node-Agent for remote VPN nodes.
package nodeagent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// AgentVersion is the default node-agent version and can be overridden at build time via -ldflags.
var AgentVersion = "3.0.0"

const maxBodyBytes = 16384

var (
	defaultServices = map[string]bool{
		"xray":        true,
		"awg-monitor": true,
		"dnsmasq":     true,
		"x-ui":        true,
	}
	defaultSpeeds = map[string]bool{
		"10":     true,
		"30":     true,
		"50":     true,
		"100":    true,
		"max":    true,
		"punish": true,
	}
	pingHosts = []string{"8.8.8.8", "1.1.1.1", "77.88.8.8", "telegram.org", "instagram.com"}
	ifaceRe   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,16}$`)
	pubkeyRe  = regexp.MustCompile(`^[A-Za-z0-9+/]{42,44}={0,2}$`)
	seCleanRe = regexp.MustCompile(`[^0-9a-fA-F.:]`)
)

// CmdResult holds the outcome of a subprocess execution.
type CmdResult struct {
	ReturnCode int
	Stdout     string
	Stderr     string
}

// Runner executes system commands (replaceable in unit tests).
type Runner func(ctx context.Context, argv []string) CmdResult

// Config configures the mTLS Node-Agent daemon.
type Config struct {
	BindHost          string
	BindPort          int
	CACertPath        string
	ServerCertPath    string
	ServerKeyPath     string
	AllowedClientIP   string
	UseSudo           bool
	VPNSubnet         netip.Prefix
	AllowedContainers map[string]bool
	AllowedServices   map[string]bool
	AllowedSpeeds     map[string]bool
	Runner            Runner
}

// ConfigFromEnv loads agent configuration from environment variables matching agent/node_agent.py.
func ConfigFromEnv() Config {
	host := getEnv("AGENT_BIND_HOST", "0.0.0.0")
	port, err := strconv.Atoi(getEnv("AGENT_BIND_PORT", "9443"))
	if err != nil || port <= 0 {
		port = 9443
	}
	useSudoStr := strings.ToLower(getEnv("AGENT_USE_SUDO", "true"))
	useSudo := useSudoStr == "1" || useSudoStr == "true" || useSudoStr == "yes"

	subnetStr := getEnv("VPN_SUBNET", "10.8.0.0/16")
	subnet, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		subnet = netip.MustParsePrefix("10.8.0.0/16")
	} else {
		subnet = subnet.Masked()
	}

	containers := make(map[string]bool)
	for _, c := range strings.Split(getEnv("AGENT_ALLOWED_CONTAINERS", "amnezia-awg2,amnezia-awg,xray,3x-ui"), ",") {
		c = strings.TrimSpace(c)
		if c != "" {
			containers[c] = true
		}
	}

	return Config{
		BindHost:          host,
		BindPort:          port,
		CACertPath:        getEnv("AGENT_CA_CERT", "/etc/vpn-node-agent/certs/ca.crt"),
		ServerCertPath:    getEnv("AGENT_SERVER_CERT", "/etc/vpn-node-agent/certs/ru-agent.crt"),
		ServerKeyPath:     getEnv("AGENT_SERVER_KEY", "/etc/vpn-node-agent/certs/ru-agent.key"),
		AllowedClientIP:   strings.TrimSpace(os.Getenv("AGENT_ALLOWED_CLIENT_IP")),
		UseSudo:           useSudo,
		VPNSubnet:         subnet,
		AllowedContainers: containers,
		AllowedServices:   copyMap(defaultServices),
		AllowedSpeeds:     copyMap(defaultSpeeds),
		Runner:            defaultRunner,
	}
}

func getEnv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func copyMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func defaultRunner(ctx context.Context, argv []string) CmdResult {
	if len(argv) == 0 {
		return CmdResult{ReturnCode: 1, Stderr: "empty command"}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	rc := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			rc = exitErr.ExitCode()
		} else {
			rc = 1
		}
	}
	return CmdResult{
		ReturnCode: rc,
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
	}
}

type dumpCacheEntry struct {
	res       CmdResult
	expiresAt time.Time
}

// Agent implements the HTTP handlers and system collectors for vpn-node-agent.
type Agent struct {
	cfg        Config
	cpuMu      sync.Mutex
	hasCPU     bool
	prevTot    uint64
	prevIdl    uint64
	lastCPUPct float64
	lastCPUTS  time.Time
	dumpMu     sync.Mutex
	dumpCache  map[string]dumpCacheEntry
}

// New creates a new Agent instance.
func New(cfg Config) *Agent {
	if cfg.Runner == nil {
		cfg.Runner = defaultRunner
	}
	if len(cfg.AllowedServices) == 0 {
		cfg.AllowedServices = copyMap(defaultServices)
	}
	if len(cfg.AllowedSpeeds) == 0 {
		cfg.AllowedSpeeds = copyMap(defaultSpeeds)
	}
	if !cfg.VPNSubnet.IsValid() {
		cfg.VPNSubnet = netip.MustParsePrefix("10.8.0.0/16")
	}
	return &Agent{cfg: cfg, dumpCache: make(map[string]dumpCacheEntry)}
}

func (a *Agent) cmdPrefix() []string {
	if a.cfg.UseSudo && os.Geteuid() != 0 {
		return []string{"sudo", "-n"}
	}
	return nil
}

func (a *Agent) runTimeout(timeout time.Duration, argv ...string) CmdResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return a.cfg.Runner(ctx, argv)
}

func round1(v float64) float64 {
	return math.Round(v*10.0) / 10.0
}

func readCPUPair() (uint64, uint64, error) {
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
		n, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			continue
		}
		vals = append(vals, n)
		sum += n
	}
	if len(vals) < 4 {
		return 0, 0, errors.New("invalid /proc/stat fields")
	}
	idle := vals[3]
	if len(vals) > 4 {
		idle += vals[4]
	}
	return sum, idle, nil
}

func calcCPUPct(t1, i1, t2, i2 uint64) float64 {
	if t2 <= t1 {
		return 0.0
	}
	dt := float64(t2 - t1)
	di := 0.0
	if i2 > i1 {
		di = float64(i2 - i1)
	}
	if di > dt {
		di = dt
	}
	pct := round1((1.0 - (di / dt)) * 100.0)
	if pct < 0 {
		return 0.0
	}
	if pct > 100 {
		return 100.0
	}
	return pct
}

// CollectMetrics reads /proc/stat, /proc/meminfo, /proc/uptime, /proc/net/dev, and statfs("/").
func (a *Agent) CollectMetrics() map[string]any {
	a.cpuMu.Lock()
	var cpuPct float64
	now := time.Now()
	if !a.hasCPU {
		t1, i1, _ := readCPUPair()
		time.Sleep(150 * time.Millisecond)
		t2, i2, _ := readCPUPair()
		if t2 > t1 {
			cpuPct = calcCPUPct(t1, i1, t2, i2)
		}
		a.prevTot, a.prevIdl, a.hasCPU = t2, i2, true
		a.lastCPUPct, a.lastCPUTS = cpuPct, now
	} else if now.Sub(a.lastCPUTS) < time.Second {
		cpuPct = a.lastCPUPct
	} else {
		t2, i2, _ := readCPUPair()
		if t2 > a.prevTot && (t2-a.prevTot) >= 10 {
			cpuPct = calcCPUPct(a.prevTot, a.prevIdl, t2, i2)
			a.prevTot, a.prevIdl = t2, i2
			a.lastCPUPct, a.lastCPUTS = cpuPct, now
		} else {
			cpuPct = a.lastCPUPct
		}
	}
	a.cpuMu.Unlock()

	cpuStr := strconv.FormatFloat(cpuPct, 'f', 1, 64)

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
			val, err := strconv.ParseUint(fields[0], 10, 64)
			if err != nil {
				continue
			}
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
	ramUsed := round1(float64(memUsedKB) / (1024.0 * 1024.0))
	ramTotal := round1(float64(memTotalKB) / (1024.0 * 1024.0))
	ramPct := 0.0
	if memTotalKB > 0 {
		ramPct = round1((float64(memUsedKB) / float64(memTotalKB)) * 100.0)
	}

	uptimeStr := "0ч 0м"
	if udata, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(udata))
		if len(fields) > 0 {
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

	var netRecv, netSent uint64
	if ndata, err := os.ReadFile("/proc/net/dev"); err == nil {
		lines := strings.Split(string(ndata), "\n")
		for idx, line := range lines {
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
			rx, _ := strconv.ParseUint(cols[0], 10, 64)
			tx, _ := strconv.ParseUint(cols[8], 10, 64)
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
	if err := syscall.Statfs("/", &st); err == nil {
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
			diskPct = round1((float64(usedB) / float64(totalB)) * 100.0)
		}
	}

	return map[string]any{
		"cpu":        cpuStr,
		"ram":        ramPct,
		"ram_used":   ramUsed,
		"ram_total":  ramTotal,
		"uptime":     uptimeStr,
		"net_recv":   netRecv,
		"net_sent":   netSent,
		"disk":       diskPct,
		"disk_used":  diskUsed,
		"disk_total": diskTotal,
	}
}

func (a *Agent) pingOne(host string) string {
	res := a.runTimeout(3*time.Second, "ping", "-c", "1", "-W", "1", "-q", host)
	if res.ReturnCode == 0 {
		for _, line := range strings.Split(res.Stdout, "\n") {
			if strings.Contains(line, "rtt ") || strings.Contains(line, "round-trip") {
				if _, right, ok := strings.Cut(line, "="); ok {
					parts := strings.Split(strings.TrimSpace(right), "/")
					if len(parts) >= 2 {
						return parts[1]
					}
				}
			}
		}
	}
	return "timeout"
}

// CollectPing pings PING_HOSTS concurrently preserving exact host order.
func (a *Agent) CollectPing() []string {
	out := make([]string, len(pingHosts))
	var wg sync.WaitGroup
	for i, h := range pingHosts {
		wg.Add(1)
		go func(idx int, host string) {
			defer wg.Done()
			out[idx] = a.pingOne(host)
		}(i, h)
	}
	wg.Wait()
	return out
}

func (a *Agent) dockerInspectStatus(container string) string {
	if !a.cfg.AllowedContainers[container] {
		return "forbidden"
	}
	argv := append(a.cmdPrefix(), "docker", "inspect", "--format", "{{.State.Status}}", container)
	res := a.runTimeout(4*time.Second, argv...)
	if res.ReturnCode == 0 {
		trimmed := strings.TrimSpace(res.Stdout)
		if trimmed != "" {
			first, _, _ := strings.Cut(trimmed, "\n")
			return strings.TrimSpace(first)
		}
	}
	return "stopped"
}

func (a *Agent) systemdStatus(service string) string {
	if !a.cfg.AllowedServices[service] {
		return "forbidden"
	}
	res := a.runTimeout(3*time.Second, "systemctl", "is-active", service)
	trimmed := strings.TrimSpace(res.Stdout)
	if trimmed == "" {
		return "inactive"
	}
	return trimmed
}

// CollectMonitor inspects Xray PID and active TCP :443 connections.
func (a *Agent) CollectMonitor(seHost string) map[string]any {
	xrayPid := "?"
	xrayOK := false
	for _, cname := range []string{"xray", "3x-ui"} {
		if !a.cfg.AllowedContainers[cname] {
			continue
		}
		argv := append(a.cmdPrefix(), "docker", "inspect", "-f", "{{.State.Pid}}", cname)
		res := a.runTimeout(4*time.Second, argv...)
		out := strings.TrimSpace(res.Stdout)
		if res.ReturnCode == 0 && isDigits(out) && out != "0" {
			xrayPid = out
			xrayOK = true
			break
		}
	}
	if !xrayOK {
		res := a.runTimeout(3*time.Second, "pgrep", "-x", "xray")
		if res.ReturnCode == 0 {
			first, _, _ := strings.Cut(strings.TrimSpace(res.Stdout), "\n")
			if strings.TrimSpace(first) != "" {
				xrayPid = strings.TrimSpace(first)
				xrayOK = true
			}
		}
	}

	connSW := 0
	part := seHost
	if idx := strings.LastIndexByte(seHost, '@'); idx >= 0 {
		part = seHost[idx+1:]
	}
	cleanSE := seCleanRe.ReplaceAllString(strings.TrimSpace(part), "")
	var res CmdResult
	if cleanSE != "" {
		res = a.runTimeout(4*time.Second, "ss", "-tnH", "state", "established", "dst", cleanSE+":443")
	} else {
		res = a.runTimeout(4*time.Second, "ss", "-tnH", "state", "established", "(", "dport", "=", ":443", "or", "sport", "=", ":443", ")")
	}
	if res.ReturnCode == 0 {
		for _, l := range strings.Split(res.Stdout, "\n") {
			if strings.TrimSpace(l) != "" {
				connSW++
			}
		}
	}

	return map[string]any{
		"ok":       true,
		"xray_ok":  xrayOK,
		"xray_pid": xrayPid,
		"conn_sw":  connSW,
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (a *Agent) validateVPNIP(ip string) (netip.Addr, bool) {
	if ip == "" || strings.ContainsRune(ip, '%') {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || !a.cfg.VPNSubnet.Contains(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

func (a *Agent) tcApply(container, iface, ip, speed string) (int, string, string) {
	if !a.cfg.AllowedContainers[container] {
		return 403, "", "Container not allowed"
	}
	if !ifaceRe.MatchString(iface) {
		return 400, "", "Invalid interface"
	}
	addr, ok := a.validateVPNIP(ip)
	if !ok {
		return 400, "", "Invalid VPN IP"
	}
	if !a.cfg.AllowedSpeeds[speed] {
		return 400, "", "Invalid speed"
	}

	oct := addr.As4()
	classID := strings.TrimLeft(fmt.Sprintf("%02x%02x", oct[2], oct[3]), "0")
	if classID == "" {
		classID = "1"
	}
	hexIP := fmt.Sprintf("%02x%02x%02x%02x", oct[0], oct[1], oct[2], oct[3])
	ingressPrio, _ := strconv.ParseInt(classID, 16, 64)

	var cmdStr string
	if speed != "max" {
		rate := speed + "mbit"
		burst := "500k"
		if speed == "punish" {
			rate = "1kbit"
			burst = "16k"
		}
		egressCmd := fmt.Sprintf(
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
		ingressCmd := fmt.Sprintf(
			"tc qdisc add dev %s handle ffff: ingress 2>/dev/null || true; "+
				"tc filter del dev %s parent ffff: protocol ip prio %d 2>/dev/null || true; "+
				"tc filter add dev %s parent ffff: protocol ip prio %d u32 match ip src %s/32 "+
				"police rate %s burst %s mtu 64k drop",
			iface, iface, ingressPrio, iface, ingressPrio, ip, rate, burst,
		)
		cmdStr = egressCmd + "; " + ingressCmd
	} else {
		cmdStr = fmt.Sprintf(
			"tc filter del dev %s protocol ip parent 1:0 prio 1 u32 match ip dst %s/32 2>/dev/null || true; "+
				"tc class del dev %s classid 1:%s 2>/dev/null || true; "+
				"tc filter del dev %s parent ffff: protocol ip prio %d 2>/dev/null || true",
			iface, ip, iface, classID, iface, ingressPrio,
		)
	}

	argv := append(a.cmdPrefix(), "docker", "exec", container, "sh", "-c", cmdStr)
	res := a.runTimeout(15*time.Second, argv...)
	return res.ReturnCode, res.Stdout, res.Stderr
}

func strField(m map[string]any, key, def string) string {
	v, ok := m[key]
	if !ok {
		return def
	}
	if v == nil {
		return "None"
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	case float64:
		if x == math.Trunc(x) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

// HandleVPNOp validates and executes a structured /vpn-op request.
func (a *Agent) HandleVPNOp(payload map[string]any) (int, map[string]any) {
	op := strField(payload, "op", "")
	container := strField(payload, "container", "amnezia-awg2")
	if !a.cfg.AllowedContainers[container] {
		return 403, map[string]any{"ok": false, "error": "Container not allowed"}
	}
	wgCmd := strField(payload, "wg_cmd", "awg")
	if wgCmd != "awg" && wgCmd != "wg" {
		return 400, map[string]any{"ok": false, "error": "Invalid wg_cmd"}
	}
	iface := strField(payload, "iface", "awg0")
	if !ifaceRe.MatchString(iface) {
		return 400, map[string]any{"ok": false, "error": "Invalid iface"}
	}

	prefix := append(a.cmdPrefix(), "docker", "exec", container)
	var res CmdResult

	switch op {
	case "show_all_dump":
		cacheKey := container + ":" + wgCmd
		now := time.Now()
		a.dumpMu.Lock()
		if c, ok := a.dumpCache[cacheKey]; ok && now.Before(c.expiresAt) {
			a.dumpMu.Unlock()
			res = c.res
			break
		}
		a.dumpMu.Unlock()
		res = a.runTimeout(12*time.Second, append(prefix, wgCmd, "show", "all", "dump")...)
		if res.ReturnCode == 0 {
			a.dumpMu.Lock()
			if a.dumpCache == nil {
				a.dumpCache = make(map[string]dumpCacheEntry)
			}
			a.dumpCache[cacheKey] = dumpCacheEntry{res: res, expiresAt: time.Now().Add(2 * time.Second)}
			a.dumpMu.Unlock()
		}
	case "show_dump":
		res = a.runTimeout(12*time.Second, append(prefix, wgCmd, "show", iface, "dump")...)
	case "show_allowed_ips":
		res = a.runTimeout(12*time.Second, append(prefix, wgCmd, "show", iface, "allowed-ips")...)
	case "read_clients_table":
		res = a.runTimeout(8*time.Second, append(prefix, "cat", "/opt/amnezia/awg/clientsTable")...)
	case "remove_peer":
		pubkey := strField(payload, "pubkey", "")
		if !pubkeyRe.MatchString(pubkey) {
			return 400, map[string]any{"ok": false, "error": "Invalid WireGuard public key"}
		}
		res = a.runTimeout(10*time.Second, append(prefix, wgCmd, "set", iface, "peer", pubkey, "remove")...)
		a.dumpMu.Lock()
		delete(a.dumpCache, container+":"+wgCmd)
		a.dumpMu.Unlock()
	case "quick_save":
		res = a.runTimeout(10*time.Second, append(prefix, wgCmd+"-quick", "save", "/opt/amnezia/awg/"+iface+".conf")...)
		if res.ReturnCode != 0 {
			res = a.runTimeout(10*time.Second, append(prefix, wgCmd+"-quick", "save", iface)...)
		}
		a.dumpMu.Lock()
		delete(a.dumpCache, container+":"+wgCmd)
		a.dumpMu.Unlock()
	case "tc_qdisc_show":
		res = a.runTimeout(8*time.Second, append(prefix, "tc", "qdisc", "show", "dev", iface)...)
	case "tc_apply":
		rc, out, errStr := a.tcApply(container, iface, strField(payload, "ip", ""), strField(payload, "speed", ""))
		status := 400
		if rc == 0 || rc == 200 {
			status = 200
		}
		return status, map[string]any{
			"ok":         rc == 0,
			"returncode": rc,
			"stdout":     out,
			"stderr":     errStr,
		}
	default:
		return 400, map[string]any{"ok": false, "error": "Unknown op"}
	}

	return 200, map[string]any{
		"ok":         res.ReturnCode == 0,
		"returncode": res.ReturnCode,
		"stdout":     res.Stdout,
		"stderr":     res.Stderr,
	}
}

func sendJSON(w http.ResponseWriter, code int, data map[string]any) {
	raw, err := json.Marshal(data)
	if err != nil {
		raw = []byte(`{"ok":false,"error":"marshal error"}`)
		code = 500
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

func (a *Agent) checkClientIP(r *http.Request) bool {
	if a.cfg.AllowedClientIP == "" {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host == a.cfg.AllowedClientIP
}

func readJSONBody(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	if r.ContentLength > maxBodyBytes {
		sendJSON(w, 413, map[string]any{"ok": false, "error": "Payload too large"})
		return nil, false
	}
	limited := io.LimitReader(r.Body, maxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		sendJSON(w, 400, map[string]any{"ok": false, "error": "Invalid body"})
		return nil, false
	}
	if len(raw) > maxBodyBytes {
		sendJSON(w, 413, map[string]any{"ok": false, "error": "Payload too large"})
		return nil, false
	}
	if strings.TrimSpace(string(raw)) == "" {
		return map[string]any{}, true
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		sendJSON(w, 400, map[string]any{"ok": false, "error": "Invalid JSON"})
		return nil, false
	}
	return obj, true
}

// ServeHTTP handles all Node-Agent HTTP routes identically to NodeAgentHandler in Python.
func (a *Agent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.checkClientIP(r) {
		sendJSON(w, 403, map[string]any{"ok": false, "error": "Client IP rejected"})
		return
	}
	path := r.URL.Path

	switch r.Method {
	case http.MethodGet:
		switch path {
		case "/health":
			sendJSON(w, 200, map[string]any{"ok": true, "version": AgentVersion})
		case "/metrics":
			sendJSON(w, 200, map[string]any{"ok": true, "metrics": a.CollectMetrics()})
		case "/ping":
			sendJSON(w, 200, map[string]any{"ok": true, "results": a.CollectPing()})
		case "/monitor":
			sendJSON(w, 200, a.CollectMonitor(r.URL.Query().Get("se_host")))
		case "/services":
			container := "amnezia-awg2"
			if cand := r.URL.Query().Get("container"); cand != "" && a.cfg.AllowedContainers[cand] {
				container = cand
			}
			var contSt, xraySt, dnsSt, monSt string
			var wg sync.WaitGroup
			wg.Add(4)
			go func() { defer wg.Done(); contSt = a.dockerInspectStatus(container) }()
			go func() { defer wg.Done(); xraySt = a.dockerInspectStatus("xray") }()
			go func() { defer wg.Done(); dnsSt = a.systemdStatus("dnsmasq") }()
			go func() { defer wg.Done(); monSt = a.systemdStatus("awg-monitor") }()
			wg.Wait()
			if xraySt == "stopped" {
				xraySt = a.systemdStatus("xray")
			}
			sendJSON(w, 200, map[string]any{
				"ok":          true,
				"container":   contSt,
				"xray":        xraySt,
				"dnsmasq":     dnsSt,
				"awg_monitor": monSt,
			})
		default:
			if strings.HasPrefix(path, "/logs/") {
				cont := strings.TrimPrefix(path, "/logs/")
				if !a.cfg.AllowedContainers[cont] && cont != "xray" && cont != "3x-ui" {
					sendJSON(w, 403, map[string]any{"ok": false, "error": "Container not allowed"})
					return
				}
				lines := 80
				if ls := r.URL.Query().Get("lines"); ls != "" {
					if n, err := strconv.Atoi(ls); err == nil && n >= 10 && n <= 300 {
						lines = n
					}
				}
				argv := append(a.cmdPrefix(), "docker", "logs", "--tail", strconv.Itoa(lines), cont)
				res := a.runTimeout(8*time.Second, argv...)
				sendJSON(w, 200, map[string]any{"ok": res.ReturnCode == 0, "container": cont, "logs": strings.TrimSpace(res.Stdout + "\n" + res.Stderr)})
				return
			}
			sendJSON(w, 404, map[string]any{"ok": false, "error": "Not found"})
		}

	case http.MethodPost:
		payload, ok := readJSONBody(w, r)
		if !ok {
			return
		}
		switch path {
		case "/vpn-op":
			code, resp := a.HandleVPNOp(payload)
			sendJSON(w, code, resp)
		case "/service/restart":
			container := strings.TrimSpace(strField(payload, "container", ""))
			service := strings.TrimSpace(strField(payload, "service", ""))
			if container != "" {
				if !a.cfg.AllowedContainers[container] {
					sendJSON(w, 403, map[string]any{"ok": false, "error": "Container not allowed"})
					return
				}
				if a.dockerInspectStatus(container) != "stopped" {
					argv := append(a.cmdPrefix(), "docker", "restart", container)
					res := a.runTimeout(25*time.Second, argv...)
					code := 500
					if res.ReturnCode == 0 {
						code = 200
					}
					sendJSON(w, code, map[string]any{"ok": res.ReturnCode == 0})
					return
				}
			}
			if service != "" {
				if !a.cfg.AllowedServices[service] {
					sendJSON(w, 403, map[string]any{"ok": false, "error": "Service not allowed"})
					return
				}
				argv := append(a.cmdPrefix(), "systemctl", "restart", service)
				res := a.runTimeout(20*time.Second, argv...)
				code := 500
				if res.ReturnCode == 0 {
					code = 200
				}
				sendJSON(w, code, map[string]any{"ok": res.ReturnCode == 0})
				return
			}
			sendJSON(w, 400, map[string]any{"ok": false, "error": "Target required"})
		case "/system/reboot":
			argv := append(a.cmdPrefix(), "systemctl", "reboot")
			go func() {
				_ = exec.Command(argv[0], argv[1:]...).Start()
			}()
			sendJSON(w, 200, map[string]any{"ok": true})
		default:
			sendJSON(w, 404, map[string]any{"ok": false, "error": "Not found"})
		}

	default:
		sendJSON(w, 405, map[string]any{"ok": false, "error": "Method not allowed"})
	}
}

// BuildTLSConfig loads CA and Server certificates and enforces mTLS (RequireAndVerifyClientCert).
func BuildTLSConfig(caPath, certPath, keyPath string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("failed to parse CA certificate")
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

type noDelayListener struct {
	*net.TCPListener
}

func (l noDelayListener) Accept() (net.Conn, error) {
	tc, err := l.AcceptTCP()
	if err != nil {
		return nil, err
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	return tc, nil
}

// ListenTLS binds a TCP listener with TCP_NODELAY wrapped in mTLS.
func ListenTLS(addr string, tlsCfg *tls.Config) (net.Listener, error) {
	tcpAddr, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(noDelayListener{ln}, tlsCfg), nil
}
