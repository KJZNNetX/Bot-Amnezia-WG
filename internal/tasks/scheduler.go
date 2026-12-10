// Package tasks runs periodic telemetry collection, billing checks, GPG AES-256 backups, and live widgets.
package tasks

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

type netPrev struct {
	recv int64
	sent int64
	ts   float64
}

// Manager holds state for periodic background jobs.
type Manager struct {
	Cfg   *config.Config
	Store *db.Store
	VPN   *vpn.Engine
	Bot   *tgapi.Client

	mu               sync.Mutex
	lastAnomalyAlert time.Time
	nodeNetCache     map[string]netPrev
	nodeFailCounts   map[string]int
	nodeDownAlerted  map[string]bool
	widgetNetPrev    map[string]netPrev
	lastSeenCrashTS  string
}

func NewManager(cfg *config.Config, store *db.Store, eng *vpn.Engine, bot *tgapi.Client) *Manager {
	m := &Manager{
		Cfg:             cfg,
		Store:           store,
		VPN:             eng,
		Bot:             bot,
		nodeNetCache:    make(map[string]netPrev),
		nodeFailCounts:  make(map[string]int),
		nodeDownAlerted: make(map[string]bool),
		widgetNetPrev:   make(map[string]netPrev),
	}
	if raw, err := os.ReadFile(filepath.Join(cfg.DataDir, "xray_last_crash.txt")); err == nil {
		m.lastSeenCrashTS = strings.TrimSpace(string(raw))
	}
	return m
}

func (m *Manager) notifyAdmins(text, parseMode string) {
	if m.Bot == nil {
		return
	}
	for _, aid := range m.Cfg.AdminIDs {
		_, _ = m.Bot.SendMessage(aid, text, &tgapi.SendOptions{ParseMode: parseMode})
	}
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case int:
		return float64(x)
	case int64:
		return float64(x)
	}
	return 0
}

func toInt64(v any) int64 {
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
	}
	return 0
}

func readLoadAvg1() float64 {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(fields[0], 64)
	return v
}

// CollectMetrics polls all configured nodes every 5 minutes, records server_stats, and alerts on downtime/anomalies.
func (m *Manager) CollectMetrics() {
	nowSec := float64(time.Now().UnixNano()) / 1e9
	for i := range m.Cfg.Nodes {
		node := &m.Cfg.Nodes[i]
		alias := node.Alias
		met := m.VPN.GetNodeMetrics(node)
		m.mu.Lock()
		if met != nil {
			wasDown := m.nodeDownAlerted[alias]
			m.nodeDownAlerted[alias] = false
			m.nodeFailCounts[alias] = 0
			prev, hasPrev := m.nodeNetCache[alias]
			nr := toInt64(met["net_recv"])
			ns := toInt64(met["net_sent"])
			var rx, tx float64
			if hasPrev && nowSec-prev.ts > 0 {
				dt := nowSec - prev.ts
				if nr > prev.recv {
					rx = float64(nr-prev.recv) / dt
				}
				if ns > prev.sent {
					tx = float64(ns-prev.sent) / dt
				}
			}
			m.nodeNetCache[alias] = netPrev{recv: nr, sent: ns, ts: nowSec}
			m.mu.Unlock()

			if wasDown {
				m.notifyAdmins(fmt.Sprintf("✅ <b>СВЯЗЬ С СЕРВЕРОМ ВОССТАНОВЛЕНА!</b>\n\nСервер <b>%s</b> снова в сети и отвечает штатно.", html.EscapeString(alias)), "HTML")
			}
			cpu := toFloat(met["cpu"])
			ram := toFloat(met["ram"])
			if m.Store != nil {
				_ = m.Store.LogServerStat(alias, cpu, ram, rx, tx)
				if strings.Contains(alias, "SE") {
					_ = m.Store.LogServerStat("SE", cpu, ram, rx, tx)
				} else if strings.Contains(alias, "RU") {
					_ = m.Store.LogServerStat("RU", cpu, ram, rx, tx)
				}
			}
		} else {
			m.nodeFailCounts[alias]++
			shouldAlert := m.nodeFailCounts[alias] >= 2 && !m.nodeDownAlerted[alias]
			if shouldAlert {
				m.nodeDownAlerted[alias] = true
			}
			m.mu.Unlock()
			if shouldAlert {
				hStr := node.Host
				if hStr == "" {
					hStr = "Remote"
				}
				m.notifyAdmins(fmt.Sprintf(
					"🚨 <b>ВНИМАНИЕ: СЕРВЕР НЕДОСТУПЕН!</b>\n\nСервер <b>%s</b> (<code>%s</code>) не отвечает на запросы более 5 минут.\nПроверьте доступность хоста!",
					html.EscapeString(alias), html.EscapeString(hStr),
				), "HTML")
			}
		}
	}

	m.VPN.CheckAndRestoreQoS()

	m.mu.Lock()
	canAlert := time.Since(m.lastAnomalyAlert) >= 10*time.Minute
	m.mu.Unlock()
	if canAlert && m.Store != nil {
		cpuThresh, _ := strconv.ParseFloat(m.Store.GetSetting("anomaly_cpu_threshold", strconv.Itoa(m.Cfg.AnomalyCPUThreshold)), 64)
		ramThresh, _ := strconv.ParseFloat(m.Store.GetSetting("anomaly_ram_threshold", strconv.Itoa(m.Cfg.AnomalyRAMThreshold)), 64)
		if cpuThresh <= 0 {
			cpuThresh = 90
		}
		if ramThresh <= 0 {
			ramThresh = 85
		}
		loc := m.VPN.GetLocalMetrics()
		cpuLoc := toFloat(loc["cpu"])
		ramLoc := toFloat(loc["ram"])
		var alerts []string
		if cpuLoc > cpuThresh {
			time.Sleep(3 * time.Second)
			loc2 := m.VPN.GetLocalMetrics()
			cpuConfirm := toFloat(loc2["cpu"])
			load1 := readLoadAvg1()
			ncpu := float64(max(1, runtime.NumCPU()))
			if cpuConfirm > cpuThresh || (load1/ncpu*100.0) > cpuThresh {
				alerts = append(alerts, fmt.Sprintf("🔥 CPU: %.1f%% (LA: %.2f, порог: %.0f%%)", cpuConfirm, load1, cpuThresh))
			}
		}
		if ramLoc > ramThresh {
			alerts = append(alerts, fmt.Sprintf("💾 RAM: %.1f%% (порог: %.0f%%)", ramLoc, ramThresh))
		}
		if len(alerts) > 0 {
			m.mu.Lock()
			m.lastAnomalyAlert = time.Now()
			m.mu.Unlock()
			var esc []string
			for _, a := range alerts {
				esc = append(esc, html.EscapeString(a))
			}
			m.notifyAdmins("🚨 <b>АНОМАЛИЯ НА SE СЕРВЕРЕ!</b>\n\n"+strings.Join(esc, "\n"), "HTML")
		}
	}
}

func snapshotSQLite(srcPath, dstPath string) bool {
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(10000)", filepath.ToSlash(srcPath))
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return false
	}
	defer conn.Close()
	escaped := strings.ReplaceAll(dstPath, "'", "''")
	if _, err := conn.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		// Fallback raw copy if VACUUM INTO fails on read-only mount
		raw, rerr := os.ReadFile(srcPath)
		if rerr != nil {
			return false
		}
		return os.WriteFile(dstPath, raw, 0o600) == nil
	}
	return true
}

func copyFile(src, dst string) bool {
	in, err := os.Open(src)
	if err != nil {
		return false
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return false
	}
	_, cerr := io.Copy(out, in)
	_ = out.Close()
	return cerr == nil
}

// SendBackupArchive creates a hot SQLite snapshot and GPG AES-256 encrypted tar.gz; blocks unencrypted DB leaks when key is missing.
func SendBackupArchive(cfg *config.Config, bot *tgapi.Client, chatID int64, header string) {
	if bot == nil {
		return
	}
	stamp := time.Now().Format("20060102_150405")
	encKey := strings.TrimSpace(cfg.BackupEncryptionKey)
	if encKey == "" {
		encKey = strings.TrimSpace(os.Getenv("BACKUP_ENCRYPTION_KEY"))
	}
	gpgBin, _ := exec.LookPath("gpg")

	tmpDir, err := os.MkdirTemp("", "kjzn_bkp_*")
	if err != nil {
		return
	}
	defer os.RemoveAll(tmpDir)

	var collected []string
	for _, pair := range [][2]string{{cfg.DBFile, "vpn_bot.db"}, {"/opt/3x-ui/db/x-ui.db", "x-ui.db"}} {
		if st, serr := os.Stat(pair[0]); serr == nil && !st.IsDir() {
			dst := filepath.Join(tmpDir, pair[1])
			if snapshotSQLite(pair[0], dst) {
				collected = append(collected, dst)
			}
		}
	}
	if st, serr := os.Stat(cfg.MetricsFile); serr == nil && !st.IsDir() {
		dst := filepath.Join(tmpDir, "metrics.csv")
		if copyFile(cfg.MetricsFile, dst) {
			collected = append(collected, dst)
		}
	}

	if encKey != "" && gpgBin != "" && len(collected) > 0 {
		tarPath := filepath.Join(tmpDir, fmt.Sprintf("kjzn_backup_%s.tar.gz", stamp))
		gpgPath := tarPath + ".gpg"
		if writeTarGz(tarPath, collected) == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			cmd := exec.CommandContext(ctx, gpgBin,
				"--batch", "--yes", "--pinentry-mode", "loopback",
				"--passphrase-fd", "0", "--symmetric", "--cipher-algo", "AES256",
				"-o", gpgPath, tarPath,
			)
			cmd.Stdin = strings.NewReader(encKey)
			err := cmd.Run()
			cancel()
			if err == nil {
				if raw, rerr := os.ReadFile(gpgPath); rerr == nil {
					base := filepath.Base(gpgPath)
					capText := fmt.Sprintf("%s\n🔐 Зашифрованный бэкап (GPG AES-256)\nРасшифровка: <code>gpg -d %s | tar -xz</code>", header, base)
					_ = bot.SendDocumentBytes(chatID, base, raw, capText, "HTML", nil)
					return
				}
			}
		}
	}

	// Refuse to send unencrypted .db files!
	_, _ = bot.SendMessage(chatID,
		fmt.Sprintf("%s\n⚠️ Отправка незашифрованных БД в Telegram заблокирована. Задайте <code>BACKUP_ENCRYPTION_KEY</code> в <code>.env</code>.", header),
		&tgapi.SendOptions{ParseMode: "HTML"},
	)
	if raw, err := os.ReadFile(cfg.MetricsFile); err == nil {
		_ = bot.SendDocumentBytes(chatID, "metrics.csv", raw, "📈 Метрики (CSV)", "", nil)
	}
}

func writeTarGz(tarPath string, files []string) error {
	f, err := os.OpenFile(tarPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	gw := gzip.NewWriter(f)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		hdr := &tar.Header{
			Name:    filepath.Base(p),
			Mode:    0o600,
			Size:    int64(len(raw)),
			ModTime: time.Now(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := bytes.NewReader(raw).WriteTo(tw); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) AutoBackup() {
	for _, aid := range m.Cfg.AdminIDs {
		SendBackupArchive(m.Cfg, m.Bot, aid, "🕐 <b>Автоматический бэкап (ежедневный)</b>")
	}
	if m.Store != nil {
		m.Store.LogAudit("AUTO_BACKUP", nil, nil, nil)
	}
}

func floorDays(d time.Duration) int {
	return int(math.Floor(d.Hours() / 24.0))
}

func (m *Manager) MorningDigest() {
	if m.Store == nil {
		return
	}
	users, err := m.Store.GetAllUsers()
	if err != nil {
		return
	}
	var expired, expiring []string
	for ip, u := range users {
		if u.TGUserID == nil || u.PaidUntil == "" {
			continue
		}
		exp, perr := db.ParsePaidUntil(u.PaidUntil)
		if perr != nil || exp.Year() >= 2099 {
			continue
		}
		alias := u.Alias
		if alias == "" {
			alias = ip
		}
		dl := floorDays(time.Until(exp))
		safe := html.EscapeString(alias)
		if dl < 0 {
			expired = append(expired, fmt.Sprintf("  🔴 %s — просрочен %d дн.", safe, -dl))
		} else if dl <= 2 {
			expiring = append(expiring, fmt.Sprintf("  🟡 %s — истекает через %d дн. (%s)", safe, dl, exp.Format("02.01")))
		}
	}
	if len(expired) == 0 && len(expiring) == 0 {
		return
	}
	lines := []string{fmt.Sprintf("📋 <b>Утренний дайджест</b> %s\n", time.Now().Format("02.01.2006"))}
	if len(expired) > 0 {
		lines = append(lines, fmt.Sprintf("🔴 <b>Просрочено (%d):</b>", len(expired)))
		lines = append(lines, expired...)
		lines = append(lines, "")
	}
	if len(expiring) > 0 {
		lines = append(lines, fmt.Sprintf("🟡 <b>Истекают скоро (%d):</b>", len(expiring)))
		lines = append(lines, expiring...)
		lines = append(lines, "")
	}
	m.notifyAdmins(strings.Join(lines, "\n"), "HTML")
}

// CheckBilling enforces overdue 1kbit QoS ("punish") and sends warn/crit notifications once per day.
func (m *Manager) CheckBilling() {
	if m.Store == nil {
		return
	}
	accounts, err := m.Store.GetBillingAccounts()
	if err != nil {
		return
	}
	warnDays, _ := strconv.Atoi(m.Store.GetSetting("billing_warn_days", strconv.Itoa(m.Cfg.BillingWarnDays)))
	critDays, _ := strconv.Atoi(m.Store.GetSetting("billing_critical_days", strconv.Itoa(m.Cfg.BillingCriticalDays)))

	for _, acc := range accounts {
		if acc.TGUserID == 0 || acc.PaidUntil == "" {
			continue
		}
		exp, perr := db.ParsePaidUntil(acc.PaidUntil)
		if perr != nil || exp.Year() >= 2099 {
			continue
		}
		dl := floorDays(time.Until(exp))
		devices, _ := m.Store.GetDevicesByTGID(acc.TGUserID)

		if dl < 0 {
			punished := 0
			for _, d := range devices {
				if d.SpeedLimit != "punish" && d.Protocol != "" {
					cur := d.SpeedLimit
					if cur == "" {
						cur = "max"
					}
					_, _ = m.Store.UpdateUserField(d.IPAddress, "prev_speed_limit", cur)
					m.VPN.ApplyLimit(d.IPAddress, "punish", d.Protocol)
					_, _ = m.Store.UpdateUserField(d.IPAddress, "speed_limit", "punish")
					punished++
				}
			}
			absDL := -dl
			if punished > 0 && !m.Store.WasNotifiedToday(acc.TGUserID, "punish") {
				_ = m.Store.MarkNotified(acc.TGUserID, "punish")
				det := fmt.Sprintf("tg_id=%d, devices=%d, paid_until=%s", acc.TGUserID, punished, acc.PaidUntil)
				m.Store.LogAudit("AUTO_PUNISH", nil, &det, nil)
				if m.Bot != nil {
					_, _ = m.Bot.SendMessage(acc.TGUserID,
						"🛑 *Срок действия истёк.*\n\nСкорость ограничена до *1 Кбит/с* на всех конфигурациях.\nЧтобы восстановить доступ — оплатите и пришлите чек через 💳 *Оплатить / Продлить*.",
						&tgapi.SendOptions{ParseMode: "Markdown"})
				}
			} else if (absDL == 3 || absDL == 7 || absDL == 14 || absDL == 30) && !m.Store.WasNotifiedToday(acc.TGUserID, fmt.Sprintf("punish_%d", absDL)) {
				_ = m.Store.MarkNotified(acc.TGUserID, fmt.Sprintf("punish_%d", absDL))
				if m.Bot != nil {
					_, _ = m.Bot.SendMessage(acc.TGUserID,
						fmt.Sprintf("🛑 *Напоминание: подписка истекла %d дн. назад.*\n\nСкорость ограничена до *1 Кбит/с*.\nНажмите 💳 *Оплатить / Продлить*, чтобы восстановить доступ.", absDL),
						&tgapi.SendOptions{ParseMode: "Markdown"})
				}
			}
		} else if dl <= critDays {
			if !m.Store.WasNotifiedToday(acc.TGUserID, "crit") {
				_ = m.Store.MarkNotified(acc.TGUserID, "crit")
				var title, act string
				switch dl {
				case 0:
					title = "🚨 *Сегодня последний день действия подписки!*"
					act = "Продлите сегодня, чтобы доступ не отключился."
				case 1:
					title = "🚨 *Завтра последний день подписки! (Остался 1 день)*"
					act = "Пришлите чек через 💳 *Оплатить / Продлить*."
				default:
					title = fmt.Sprintf("🚨 *Осталось %d дн. до конца подписки!*", dl)
					act = "Пришлите чек через 💳 *Оплатить / Продлить*."
				}
				if m.Bot != nil {
					_, _ = m.Bot.SendMessage(acc.TGUserID,
						fmt.Sprintf("%s\n\n📅 Оплачено до: `%s`\n📱 Конфигураций: *%d*\n\n%s", title, exp.Format("02.01.2006"), len(devices), act),
						&tgapi.SendOptions{ParseMode: "Markdown"})
				}
			}
		} else if dl <= warnDays {
			if !m.Store.WasNotifiedToday(acc.TGUserID, "warn") {
				_ = m.Store.MarkNotified(acc.TGUserID, "warn")
				if m.Bot != nil {
					_, _ = m.Bot.SendMessage(acc.TGUserID,
						fmt.Sprintf("⏳ *Внимание!* Через *%d дн.* истекает подписка.\n\n📅 Оплачено до: `%s`\n📱 Активных конфигураций: *%d*\n\nНажмите 💳 *Оплатить / Продлить* в меню бота.", dl, exp.Format("02.01.2006"), len(devices)),
						&tgapi.SendOptions{ParseMode: "Markdown"})
				}
			}
		}
	}
}

// WidgetSave persists the pinned live widget message coordinates.
func WidgetSave(dataDir string, chatID int64, msgID int) {
	raw, _ := json.Marshal(map[string]any{"chat_id": chatID, "msg_id": msgID})
	_ = os.WriteFile(filepath.Join(dataDir, "widget.json"), raw, 0o600)
}

func widgetLoad(dataDir string) (int64, int, bool) {
	raw, err := os.ReadFile(filepath.Join(dataDir, "widget.json"))
	if err != nil {
		return 0, 0, false
	}
	var d struct {
		ChatID int64 `json:"chat_id"`
		MsgID  int   `json:"msg_id"`
	}
	if json.Unmarshal(raw, &d) != nil || d.ChatID == 0 || d.MsgID == 0 {
		return 0, 0, false
	}
	return d.ChatID, d.MsgID, true
}

func fmtSpeed(bytesPerSec float64) string {
	bits := bytesPerSec * 8.0
	for _, u := range []string{"bps", "Kbps", "Mbps", "Gbps"} {
		if bits < 1024.0 {
			return fmt.Sprintf("%.1f %s", bits, u)
		}
		bits /= 1024.0
	}
	return fmt.Sprintf("%.1f Tbps", bits)
}

func miniBar(pct float64, width int) string {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(math.Round(pct / 100.0 * float64(width)))
	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

func (m *Manager) UpdateWidget() {
	if m.Bot == nil {
		return
	}
	chatID, msgID, ok := widgetLoad(m.Cfg.DataDir)
	if !ok {
		return
	}
	nowSec := float64(time.Now().UnixNano()) / 1e9
	stats := m.VPN.GetVPNStats(false)
	online := 0
	for _, u := range stats {
		if u.OnlineEmoji == "🟢" {
			online++
		}
	}
	total := len(stats)

	nodes := m.Cfg.Nodes
	if len(nodes) == 0 {
		nodes = []config.NodeSpec{{ID: "main", Alias: "🌐 Primary Node", Host: "local"}}
	}
	var blocks []string
	for i := range nodes {
		n := &nodes[i]
		nid := n.ID
		if nid == "" {
			nid = n.Alias
		}
		met := m.VPN.GetNodeMetrics(n)
		if met == nil {
			blocks = append(blocks, fmt.Sprintf("*%s*\n❌ `Недоступен`", n.Alias))
			continue
		}
		cpu := toFloat(met["cpu"])
		ram := toFloat(met["ram"])
		up, _ := met["uptime"].(string)
		rxB := toInt64(met["net_recv"])
		txB := toInt64(met["net_sent"])

		var dlSpd, ulSpd float64
		m.mu.Lock()
		if prev, has := m.widgetNetPrev[nid]; has && nowSec-prev.ts > 0 {
			dt := nowSec - prev.ts
			if rxB > prev.recv {
				dlSpd = float64(rxB-prev.recv) / dt
			}
			if txB > prev.sent {
				ulSpd = float64(txB-prev.sent) / dt
			}
		}
		m.widgetNetPrev[nid] = netPrev{recv: rxB, sent: txB, ts: nowSec}
		m.mu.Unlock()

		blocks = append(blocks, fmt.Sprintf(
			"*%s*\n🖥 `%s` %.0f%%   💾 `%s` %.0f%%\n⬇️ `%s`   ⬆️ `%s`\n⏱ `%s`",
			n.Alias, miniBar(cpu, 6), cpu, miniBar(ram, 6), ram, fmtSpeed(dlSpd), fmtSpeed(ulSpd), up,
		))
	}

	const sep = "\n━━━━━━━━━━━━━━━━━━━━\n"
	onlineLine := ""
	if total > 0 {
		onlineLine = fmt.Sprintf("🟢 %d онлайн  |  👥 %d всего\n", online, total)
	}
	txt := fmt.Sprintf("📊 *%s  |  Мониторинг*%s%s%s%s🔄 `%s`",
		m.Cfg.ProjectName, sep, strings.Join(blocks, sep), sep, onlineLine, time.Now().Format("15:04:05"))
	_ = m.Bot.EditMessageText(chatID, msgID, txt, &tgapi.SendOptions{ParseMode: "Markdown"})
}

func (m *Manager) CheckXrayCrash() {
	data := m.VPN.GetServerMonitorData("RU", true)
	if data["error"] != nil {
		return
	}
	events, ok := data["events"].([]map[string]any)
	if !ok {
		return
	}
	var latest map[string]any
	for _, ev := range events {
		if cr, _ := ev["is_crash"].(bool); cr {
			latest = ev
		}
	}
	if latest == nil {
		return
	}
	ts := fmt.Sprint(latest["ts"])
	m.mu.Lock()
	if ts == m.lastSeenCrashTS {
		m.mu.Unlock()
		return
	}
	m.lastSeenCrashTS = ts
	m.mu.Unlock()
	_ = os.WriteFile(filepath.Join(m.Cfg.DataDir, "xray_last_crash.txt"), []byte(ts), 0o600)

	nodeLbl := html.EscapeString(fmt.Sprint(data["server_alias"]))
	txt := fmt.Sprintf("⚠️ <b>XRAY ПЕРЕЗАПУСТИЛСЯ</b> (%s)\n🕐 <code>%s</code>\n🔄 PID: <code>%s</code>\n🌐 Соединений: <code>%v</code>",
		nodeLbl, html.EscapeString(ts), html.EscapeString(fmt.Sprint(data["xray_pid"])), data["conn_sw"])
	m.notifyAdmins(txt, "HTML")
}

// Start launches all periodic timers and daily HH:MM jobs until ctx is cancelled.
func (m *Manager) Start(ctx context.Context) {
	m.VPN.StartSpeedSampler(ctx)

	go func() {
		tMetrics := time.NewTicker(5 * time.Minute)
		tWidget := time.NewTicker(30 * time.Second)
		tXray := time.NewTicker(2 * time.Minute)
		tClock := time.NewTicker(30 * time.Second)
		defer tMetrics.Stop()
		defer tWidget.Stop()
		defer tXray.Stop()
		defer tClock.Stop()

		firedDay := make(map[string]string) // jobName -> YYYY-MM-DD

		for {
			select {
			case <-ctx.Done():
				return
			case <-tMetrics.C:
				go m.CollectMetrics()
			case <-tWidget.C:
				go m.UpdateWidget()
			case <-tXray.C:
				go m.CheckXrayCrash()
			case now := <-tClock.C:
				hhmm := now.Format("15:04")
				day := now.Format("2006-01-02")
				checkDaily := func(name, targetHHMM string, fn func()) {
					if hhmm == targetHHMM && firedDay[name] != day {
						firedDay[name] = day
						go fn()
					}
				}
				checkDaily("backup", m.Cfg.BackupTime, m.AutoBackup)
				checkDaily("billing", m.Cfg.BillingCheckTime, m.CheckBilling)
				checkDaily("digest", "09:00", m.MorningDigest)
			}
		}
	}()
}
