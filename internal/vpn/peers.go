package vpn

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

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
			if saveRes := e.RunVPNCmd(t, []string{wg + "-quick", "save", "/opt/amnezia/awg/" + iface + ".conf"}, 10*time.Second); saveRes == nil || saveRes.ReturnCode != 0 {
				e.RunVPNCmd(t, []string{wg + "-quick", "save", iface}, 10*time.Second)
			}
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
