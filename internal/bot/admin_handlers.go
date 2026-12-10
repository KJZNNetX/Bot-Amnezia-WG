package bot

import (
	"context"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/charts"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tasks"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
	qrcode "github.com/skip2/go-qrcode"
)

// --- Admin Helpers & Callbacks ---

func (r *Router) buildAdminDashboard() (string, tgapi.InlineKeyboardMarkup) {
	stats := r.VPN.GetVPNStats(false)
	total := len(stats)
	online := 0
	for _, s := range stats {
		if s.OnlineEmoji == "🟢" || s.OnlineEmoji == "🟡" {
			online++
		}
	}
	openTickets, _ := r.Store.GetTickets("open")
	pending, _ := r.Store.GetPendingTGUsers()
	loc := r.VPN.GetLocalMetrics()

	var nodeLines []string
	for i := range r.Cfg.Nodes {
		n := &r.Cfg.Nodes[i]
		al := html.EscapeString(n.Alias)
		if n.Host == "local" {
			nodeLines = append(nodeLines, fmt.Sprintf("• <b>%s</b>\n   🟢 CPU <code>%.0f%%</code> · RAM <code>%.0f%%</code>",
				al, floatFromAny(loc["cpu"]), floatFromAny(loc["ram"])))
		} else if m := r.VPN.GetNodeMetrics(n); m != nil {
			nodeLines = append(nodeLines, fmt.Sprintf("• <b>%s</b>\n   🟢 CPU <code>%.0f%%</code> · RAM <code>%.0f%%</code>",
				al, floatFromAny(m["cpu"]), floatFromAny(m["ram"])))
		} else {
			nodeLines = append(nodeLines, fmt.Sprintf("• <b>%s</b>\n   🔴 Офлайн / недоступен", al))
		}
	}
	nodesBlock := "• Ноды не настроены"
	if len(nodeLines) > 0 {
		nodesBlock = strings.Join(nodeLines, "\n")
	}
	alertsLine := ""
	if len(openTickets) > 0 || len(pending) > 0 {
		alertsLine = fmt.Sprintf("\n💬 Тикеты: <b>%d</b>  ·  🚪 Зал: <b>%d</b>", len(openTickets), len(pending))
	}
	devName := html.EscapeString(r.Cfg.DeveloperName)
	devURL := html.EscapeString(r.Cfg.DeveloperURL)
	text := fmt.Sprintf(
		"🛡 <b>%s · Admin Panel</b> <code>v%s</code>\n────────────────────\n🟢 Онлайн: <b>%d</b>  |  👥 Всего: <b>%d</b>%s\n\n📡 <b>Серверы и ноды (%d):</b>\n%s\n────────────────────\n👨‍💻 Разработчик: <a href='%s'>%s</a>\n🕐 <code>%s</code>",
		html.EscapeString(r.Cfg.ProjectName), html.EscapeString(r.Cfg.Version),
		online, total, alertsLine, len(r.Cfg.Nodes), nodesBlock,
		devURL, devName, time.Now().Format("02.01.2006  15:04"),
	)

	var rows [][]tgapi.InlineKeyboardButton
	if wh := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/"); wh != "" {
		appURL := fmt.Sprintf("%s?t=%d", wh, time.Now().Unix())
		rows = append(rows, []tgapi.InlineKeyboardButton{{Text: "🌐 Открыть Web-Панель", WebApp: &tgapi.WebApp{URL: appURL}}})
	}
	rows = append(rows,
		[]tgapi.InlineKeyboardButton{
			{Text: "🔄 Обновить", CallbackData: "admin_dash_refresh"},
			{Text: "💾 Скачать бэкап", CallbackData: "admin_backup_db"},
		},
		[]tgapi.InlineKeyboardButton{
			{Text: "📊 Графики 24ч", CallbackData: "menu_analysis"},
			{Text: "⚡ Cloudflare VLESS", CallbackData: "admin_cf_vless"},
		},
	)
	return text, tgapi.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func floatFromAny(v any) float64 {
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

func (r *Router) sendCFVless(chatID int64) {
	urlFile := os.Getenv("CF_VPN_URL_FILE")
	if urlFile == "" {
		urlFile = filepath.Join(r.Cfg.DataDir, "vpn_url.txt")
	}
	raw, err := os.ReadFile(urlFile)
	if err != nil {
		_, _ = r.TG.SendMessage(chatID, "⚠️ Файл туннеля не найден. Возможно, служба cloudflared-vpn выключена.", nil)
		return
	}
	u := strings.TrimSpace(string(raw))
	domain := strings.Split(strings.TrimPrefix(u, "https://"), "/")[0]
	if r.Cfg.CFVlessUUID == "" {
		_, _ = r.TG.SendMessage(chatID, "⚠️ Переменная CF_VLESS_UUID не задана в .env.", nil)
		return
	}
	vless := fmt.Sprintf("vless://%s@%s:443?type=ws&security=tls&path=%%2Fvpn-cf&host=%s&sni=%s#SE-Cloudflare-WS",
		r.Cfg.CFVlessUUID, domain, domain, domain)
	caption := fmt.Sprintf("🔄 <b>Cloudflare Quick Tunnel (SE)</b>\n\nДомен: <code>%s</code>\n\n<b>Ссылка для HAPP / Amnezia:</b>\n<code>%s</code>",
		html.EscapeString(domain), html.EscapeString(vless))
	if png, err := qrcode.Encode(vless, qrcode.Low, 256); err == nil {
		_ = r.TG.SendPhotoBytes(chatID, "cf_vless.png", png, caption, "HTML", nil)
	} else {
		_, _ = r.TG.SendMessage(chatID, caption, &tgapi.SendOptions{ParseMode: "HTML"})
	}
}

func (r *Router) handleAdminLinkCmd(chatID, adminID int64, txt string) {
	parts := strings.Fields(txt)
	if len(parts) != 3 {
		_, _ = r.TG.SendMessage(chatID, "ℹ️ <b>Использование:</b> <code>/link &lt;IP_КОНФИГА&gt; &lt;IP_ОСНОВНОГО_АБОНЕНТА&gt;</code>", &tgapi.SendOptions{ParseMode: "HTML"})
		return
	}
	srcIP, tgtIP := parts[1], parts[2]
	if !vpn.ValidateVPNIP(srcIP, r.Cfg.VPNSubnet) || !vpn.ValidateVPNIP(tgtIP, r.Cfg.VPNSubnet) {
		_, _ = r.TG.SendMessage(chatID, "⛔ Один из IP невалиден.", nil)
		return
	}
	tgt, _ := r.Store.GetUserByIP(tgtIP)
	if tgt == nil || tgt.TGUserID == nil {
		_, _ = r.TG.SendMessage(chatID, "⛔ Основной абонент не найден или у него не привязан TG ID.", nil)
		return
	}
	_ = r.Store.BindTGToIP(srcIP, *tgt.TGUserID)
	if tgt.PaidUntil != "" {
		_, _ = r.Store.UpdateUserField(srcIP, "paid_until", tgt.PaidUntil)
	}
	det := fmt.Sprintf("linked_to=%s,tg_id=%d", tgtIP, *tgt.TGUserID)
	r.Store.LogAudit("LINK_CONFIGS", &srcIP, &det, &adminID)
	_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✅ <b>Конфиги успешно объединены!</b>\n<code>%s</code> → <code>%s</code> (TG ID: <code>%d</code>)", srcIP, tgtIP, *tgt.TGUserID), &tgapi.SendOptions{ParseMode: "HTML"})
}

func (r *Router) runAdminSearch(chatID int64, query string) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		_, _ = r.TG.SendMessage(chatID, "⚠️ Пустой запрос.", nil)
		return
	}
	stats := r.VPN.GetVPNStats(false)
	var matches []vpn.PeerStat
	for _, s := range stats {
		if strings.Contains(strings.ToLower(s.DBAlias), q) || strings.Contains(s.IP, q) {
			matches = append(matches, s)
		}
	}
	if len(matches) == 0 {
		_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("🔍 Ничего не найдено по «%s».", vpn.SanitizeAlias(q)), nil)
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "🔍 Найдено: %d\n\n", len(matches))
	limit := 15
	if len(matches) < limit {
		limit = len(matches)
	}
	for _, u := range matches[:limit] {
		fmt.Fprintf(&b, "%s %s %s (<code>%s</code>)\n", u.OnlineEmoji, nodeFlagOrGlobe(u.ServerAlias), html.EscapeString(u.DBAlias), html.EscapeString(u.IP))
	}
	b.WriteString("\n<i>Подробное управление доступно в Web-панели.</i>")
	_, _ = r.TG.SendMessage(chatID, b.String(), &tgapi.SendOptions{ParseMode: "HTML"})
}

func (r *Router) handleAdminCallback(c *tgapi.CallbackQuery, chatID int64, msgID int) {
	uid := c.From.ID
	data := c.Data

	switch {
	case data == "admin_dash_refresh":
		dash, markup := r.buildAdminDashboard()
		_ = r.TG.EditMessageText(chatID, msgID, dash, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: markup, DisableWebPagePreview: true})
		_ = r.TG.AnswerCallbackQuery(c.ID, "Сводка обновлена 🔄", false)
	case data == "admin_backup_db":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, _ = r.TG.SendMessage(chatID, "📦 Собираю зашифрованный бэкап базы данных...", nil)
		tasks.SendBackupArchive(r.Cfg, r.TG, chatID, "📦 <b>Ручной бэкап</b>")
		r.Store.LogAudit("BACKUP", nil, nil, &uid)
	case data == "admin_cf_vless":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		r.sendCFVless(chatID)
	case strings.HasPrefix(data, "pay_ok|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		parts := strings.Split(data, "|")
		if len(parts) < 3 {
			return
		}
		tgID, _ := strconv.ParseInt(parts[1], 10, 64)
		days, _ := strconv.Atoi(parts[2])
		newISO, err := r.Store.ExtendPaidUntilForTG(tgID, days)
		if err != nil {
			_, _ = r.TG.SendMessage(chatID, "❌ Ошибка продления: "+err.Error(), nil)
			return
		}
		exp, _ := db.ParsePaidUntil(newISO)
		devs, _ := r.Store.GetDevicesByTGID(tgID)
		released := 0
		for _, d := range devs {
			if d.SpeedLimit == "punish" && d.Protocol != "" {
				tgtSpd := "max"
				if d.PrevSpeedLimit != "" && d.PrevSpeedLimit != "punish" {
					tgtSpd = d.PrevSpeedLimit
				}
				r.VPN.ApplyLimit(d.IPAddress, tgtSpd, d.Protocol)
				_, _ = r.Store.UpdateUserField(d.IPAddress, "speed_limit", tgtSpd)
				_, _ = r.Store.UpdateUserField(d.IPAddress, "prev_speed_limit", nil)
				released++
			}
		}
		det := fmt.Sprintf("tg_id=%d, days=%d, devices=%d, released=%d", tgID, days, len(devs), released)
		r.Store.LogAudit("PAY_CONFIRM", nil, &det, &uid)
		capOK := fmt.Sprintf("✅ *Оплата подтверждена*\n\n🆔 TG ID: `%d`\n📱 Устройств обновлено: *%d*\n📅 Подписка до: `%s`", tgID, len(devs), exp.Format("02.01.2006"))
		if released > 0 {
			capOK += fmt.Sprintf("\n⚡ Карцер снят: %d уст.", released)
		}
		if r.TG.EditMessageCaption(chatID, msgID, capOK, &tgapi.SendOptions{ParseMode: "Markdown"}) != nil {
			_, _ = r.TG.SendMessage(chatID, capOK, &tgapi.SendOptions{ParseMode: "Markdown"})
		}
		_, _ = r.TG.SendMessage(tgID, fmt.Sprintf("🎉 *Оплата подтверждена!*\n\nПодписка продлена до *%s*.\nВсе ваши конфигурации активны. Приятного пользования!", exp.Format("02.01.2006")), &tgapi.SendOptions{ParseMode: "Markdown"})
	case strings.HasPrefix(data, "pay_no|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, idStr, _ := strings.Cut(data, "|")
		tgID, _ := strconv.ParseInt(idStr, 10, 64)
		det := fmt.Sprintf("tg_id=%d", tgID)
		r.Store.LogAudit("PAY_REJECT", nil, &det, &uid)
		capNo := fmt.Sprintf("❌ *Оплата отклонена*\n🆔 TG ID: `%d`", tgID)
		if r.TG.EditMessageCaption(chatID, msgID, capNo, &tgapi.SendOptions{ParseMode: "Markdown"}) != nil {
			_, _ = r.TG.SendMessage(chatID, capNo, &tgapi.SendOptions{ParseMode: "Markdown"})
		}
		_, _ = r.TG.SendMessage(tgID, "❌ К сожалению, ваш чек не был принят.\n\nСвяжитесь с администратором или попробуйте снова через /start.", nil)
	case strings.HasPrefix(data, "admin_close_ticket|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_ = r.TG.EditMessageReplyMarkup(chatID, msgID, nil)
		_, idStr, _ := strings.Cut(data, "|")
		tgID, _ := strconv.ParseInt(idStr, 10, 64)
		openList, _ := r.Store.GetTickets("open")
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == tgID {
				_ = r.Store.CloseTicket(t.ID)
			}
		}
		_, _ = r.TG.SendMessage(tgID, "🎟️ <b>Ваш тикет закрыт администратором.</b>", &tgapi.SendOptions{ParseMode: "HTML"})
		_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✅ Тикет ID <code>%d</code> закрыт.", tgID), &tgapi.SendOptions{ParseMode: "HTML"})
		det := fmt.Sprintf("tg_id=%d, closed_by=admin", tgID)
		r.Store.LogAudit("SUPPORT_TICKET_CLOSE", nil, &det, &uid)
	case strings.HasPrefix(data, "admin_reply_ticket|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, idStr, _ := strings.Cut(data, "|")
		_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✍️ <b>Введите ответ для пользователя</b> <code>%s</code>\n<i>(Или нажмите \"👤 Профиль\" для отмены)</i>", html.EscapeString(idStr)), &tgapi.SendOptions{ParseMode: "HTML"})
		r.setStep(chatID, "admin_reply", idStr)
	case data == "menu_analysis":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		nodes := r.Cfg.Nodes
		if len(nodes) == 0 {
			nodes = []config.NodeSpec{{ID: "main", Alias: "🌐 Primary Node"}}
		}
		var btns []tgapi.InlineKeyboardButton
		for idx, n := range nodes {
			btns = append(btns, tgapi.InlineKeyboardButton{Text: n.Alias, CallbackData: fmt.Sprintf("analysis_chart|%d", idx)})
		}
		_, _ = r.TG.SendMessage(chatID, "📊 *Нагрузка — выберите сервер:*", &tgapi.SendOptions{
			ParseMode:   "Markdown",
			ReplyMarkup: tgapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgapi.InlineKeyboardButton{btns}},
		})
	case strings.HasPrefix(data, "analysis_chart|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, sel, _ := strings.Cut(data, "|")
		var target *config.NodeSpec
		if idx, err := strconv.Atoi(sel); err == nil && idx >= 0 && idx < len(r.Cfg.Nodes) {
			target = &r.Cfg.Nodes[idx]
		} else if len(r.Cfg.Nodes) > 0 {
			target = &r.Cfg.Nodes[0]
		}
		alias := sel
		nid := sel
		if target != nil {
			alias = target.Alias
			nid = target.ID
		}
		rows, _ := r.Store.GetServerHistory(nid, 24)
		if len(rows) == 0 {
			rows, _ = r.Store.GetServerHistory(alias, 24)
		}
		if len(rows) == 0 {
			rows, _ = r.Store.GetServerHistory("SE", 24)
		}
		report := fmt.Sprintf("❌ Мало данных для анализа %s.", alias)
		if len(rows) > 0 {
			peakCPU, peakRAM := rows[0], rows[0]
			for _, st := range rows {
				if st.CPU > peakCPU.CPU {
					peakCPU = st
				}
				if st.RAM > peakRAM.RAM {
					peakRAM = st
				}
			}
			report = fmt.Sprintf("📈 *Анализ %s за 24ч:*\n🔥 Пик CPU: `%.1f%%` (%s)\n💾 Пик RAM: `%.1f%%`\n📊 Замеров: %d",
				alias, peakCPU.CPU, time.Unix(peakCPU.Timestamp, 0).Format("02.01 15:04"), peakRAM.RAM, len(rows))
		}
		if pngBytes, err := charts.RenderLoadChartPNG(rows); err == nil && len(pngBytes) > 0 {
			_ = r.TG.SendPhotoBytes(chatID, "load_24h.png", pngBytes, report, "Markdown", nil)
		} else {
			_, _ = r.TG.SendMessage(chatID, report, &tgapi.SendOptions{ParseMode: "Markdown"})
		}
	case data == "menu_digest":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		if r.Tasks != nil {
			r.Tasks.MorningDigest()
		}
		_, _ = r.TG.SendMessage(chatID, "✅ Дайджест отправлен.", nil)
	case data == "cancel_action":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_ = r.TG.EditMessageText(chatID, msgID, "❌ Действие отменено.", nil)
	case strings.HasPrefix(data, "restart_ask|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, side, _ := strings.Cut(data, "|")
		rm := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{{
				{Text: fmt.Sprintf("⚠️ Да, перезапустить %s!", side), CallbackData: "restart_confirm|" + side},
				{Text: "❌ Отмена", CallbackData: "cancel_action"},
			}},
		}
		_ = r.TG.EditMessageText(chatID, msgID, fmt.Sprintf("⚠️ *Вы уверены?*\n\nПерезапуск *%s* отключит всех клиентов этого сервера на *10–30 секунд*.", side),
			&tgapi.SendOptions{ParseMode: "Markdown", ReplyMarkup: rm})
	case strings.HasPrefix(data, "restart_confirm|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, side, _ := strings.Cut(data, "|")
		_ = r.TG.EditMessageText(chatID, msgID, fmt.Sprintf("🔄 Перезапускаю %s...", side), nil)
		if side == "SE" {
			for _, nc := range r.Cfg.Nodes {
				if nc.Host == "local" && nc.Name != "" {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					_ = exec.CommandContext(ctx, "docker", "restart", nc.Name).Run()
					cancel()
				}
			}
			r.VPN.AutoApplyQoS()
			_ = r.TG.EditMessageText(chatID, msgID, "✅ SE перезапущен и QoS восстановлен!", nil)
			r.Store.LogAudit("RESTART_SE", nil, nil, &uid)
		} else if side == "RU" {
			for i := range r.Cfg.Nodes {
				nc := &r.Cfg.Nodes[i]
				if strings.Contains(nc.Alias, "RU") {
					if r.VPN.HasAgent(nc) {
						r.VPN.AgentRequest(nc, "POST", "/service/restart", map[string]any{"container": nc.Name}, 25*time.Second)
					} else {
						_, _ = r.VPN.RunSSHCmd(nc.Host, nc.PortStr(), "sudo docker restart "+vpn.ShellQuote(nc.Name), 25*time.Second, nc.User)
					}
					r.VPN.AutoApplyQoS()
					_ = r.TG.EditMessageText(chatID, msgID, "✅ RU перезапущен и QoS восстановлен!", nil)
					r.Store.LogAudit("RESTART_RU", nil, nil, &uid)
					break
				}
			}
		}
	case data == "menu_status":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		wID, _ := r.TG.SendMessage(chatID, "⏳ Снимаю телеметрию...", nil)
		var secs []string
		secs = append(secs, "📡 *Статус серверов*")
		for i := range r.Cfg.Nodes {
			nc := &r.Cfg.Nodes[i]
			m := r.VPN.GetNodeMetrics(nc)
			if m != nil {
				secs = append(secs, fmt.Sprintf("*%s*\n🖥 CPU: `%.1f%%`\n💾 RAM: `%.1f%%`\n⏱ Uptime: `%v`",
					nc.Alias, floatFromAny(m["cpu"]), floatFromAny(m["ram"]), m["uptime"]))
			} else {
				secs = append(secs, fmt.Sprintf("*%s*\n❌ Недоступен", nc.Alias))
			}
		}
		_ = r.TG.EditMessageText(chatID, wID, strings.Join(secs, "\n━━━━━━━━━━━━━━━━━━━━\n"), &tgapi.SendOptions{ParseMode: "Markdown"})
	case data == "menu_ping":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		var pNode *config.NodeSpec
		for i := range r.Cfg.Nodes {
			if r.Cfg.Nodes[i].Host != "local" {
				pNode = &r.Cfg.Nodes[i]
				break
			}
		}
		if pNode == nil && len(r.Cfg.Nodes) > 0 {
			pNode = &r.Cfg.Nodes[0]
		}
		if pNode != nil {
			_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("🩺 Измеряю пинг с %s...", pNode.Alias), nil)
			pings := r.VPN.GetNodePing(pNode)
			if len(pings) >= 5 {
				t := fmt.Sprintf("🩺 *Пинг с %s:*\n━━━━━━━━━━━━━━━━━━━━\n🌍 Google: `%s мс`\n🛡 Cloudflare: `%s мс`\n🌐 Yandex: `%s мс`\n✈️ Telegram: `%s мс`\n📸 Instagram: `%s мс`",
					pNode.Alias, pings[0], pings[1], pings[2], pings[3], pings[4])
				_, _ = r.TG.SendMessage(chatID, t, &tgapi.SendOptions{ParseMode: "Markdown"})
			} else {
				_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("❌ Нет ответа от %s.", pNode.Alias), nil)
			}
		}
	case data == "menu_journal":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		rm := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "🌐 Все действия", CallbackData: "journal|all"}, {Text: "💀 Скорость/Карцер", CallbackData: "journal|SET_SPEED"}},
				{{Text: "📅 Продления", CallbackData: "journal|EXTEND"}, {Text: "🗑 Удаления", CallbackData: "journal|DELETE_PEER"}},
			},
		}
		_, _ = r.TG.SendMessage(chatID, "📋 *Журнал действий — выберите фильтр:*", &tgapi.SendOptions{ParseMode: "Markdown", ReplyMarkup: rm})
	case strings.HasPrefix(data, "journal|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_, flt, _ := strings.Cut(data, "|")
		rows, _ := r.Store.GetAuditLog(50)
		var lines []string
		for _, row := range rows {
			if flt != "all" && row.Action != flt {
				continue
			}
			ts := row.Timestamp
			if len(ts) >= 16 {
				ts = ts[5:16]
			}
			lines = append(lines, fmt.Sprintf("🔹 <b>%s</b> <code>%s</code> %s %s",
				html.EscapeString(row.Action), html.EscapeString(ts), html.EscapeString(row.TargetIP), html.EscapeString(row.Details)))
			if len(lines) >= 15 {
				break
			}
		}
		if len(lines) == 0 {
			_, _ = r.TG.SendMessage(chatID, "📋 Нет записей по данному фильтру.", nil)
		} else {
			_, _ = r.TG.SendMessage(chatID, "📋 <b>Журнал аудита:</b>\n\n"+strings.Join(lines, "\n"), &tgapi.SendOptions{ParseMode: "HTML"})
		}
	case strings.HasPrefix(data, "client_stats|"):
		_, ip, _ := strings.Cut(data, "|")
		for _, st := range r.VPN.GetVPNStats(false) {
			if st.IP == ip {
				_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
				_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("📊 <b>Статистика</b>: %s\n🌍 IP: <code>%s</code>\n⏬ Скачано: %s\n⏫ Отправлено: %s\n👁 Последний вход: %s",
					html.EscapeString(st.DBAlias), html.EscapeString(ip), html.EscapeString(st.Downloaded), html.EscapeString(st.Uploaded), html.EscapeString(st.LastSeen)),
					&tgapi.SendOptions{ParseMode: "HTML"})
				return
			}
		}
		_ = r.TG.AnswerCallbackQuery(c.ID, "❌ Данных нет.", true)
	}
}
