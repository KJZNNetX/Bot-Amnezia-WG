package vpn

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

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
