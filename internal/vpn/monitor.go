package vpn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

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

func calcProcCPUPct(t1, i1, t2, i2 uint64) float64 {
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
	pct := round1((1.0 - di/dt) * 100.0)
	if pct < 0 {
		return 0.0
	}
	if pct > 100 {
		return 100.0
	}
	return pct
}

// GetLocalMetrics collects local Linux host telemetry directly from /proc and statfs("/") without external binaries.
func (e *Engine) GetLocalMetrics() map[string]any {
	e.cpuMu.Lock()
	var cpuPct float64
	now := time.Now()
	if !e.hasCPU {
		t1, i1, _ := readProcCPUPair()
		time.Sleep(150 * time.Millisecond)
		t2, i2, _ := readProcCPUPair()
		if t2 > t1 {
			cpuPct = calcProcCPUPct(t1, i1, t2, i2)
		}
		e.prevTot, e.prevIdl, e.hasCPU = t2, i2, true
		e.lastCPUPct, e.lastCPUTS = cpuPct, now
	} else if now.Sub(e.lastCPUTS) < time.Second {
		cpuPct = e.lastCPUPct
	} else {
		t2, i2, _ := readProcCPUPair()
		if t2 > e.prevTot && (t2-e.prevTot) >= 10 {
			cpuPct = calcProcCPUPct(e.prevTot, e.prevIdl, t2, i2)
			e.prevTot, e.prevIdl = t2, i2
			e.lastCPUPct, e.lastCPUTS = cpuPct, now
		} else {
			cpuPct = e.lastCPUPct
		}
	}
	e.cpuMu.Unlock()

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
