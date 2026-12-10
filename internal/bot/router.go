// Package bot implements all Telegram Bot handlers (admin, client, tickets, billing callbacks, and security decorators).
package bot

import (
	"context"
	"fmt"
	"html"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/charts"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tasks"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

var confAddrRe = regexp.MustCompile(`Address\s*=\s*([0-9.]+)(?:/[0-9]+)?`)

type stepState struct {
	kind   string // "receipt", "rename", "admin_reply", "admin_search"
	target string // ip or tg_id
}

type groupCacheEntry struct {
	member  bool
	expires time.Time
}

// Router dispatches Telegram Message and CallbackQuery updates.
type Router struct {
	Cfg   *config.Config
	Store *db.Store
	VPN   *vpn.Engine
	TG    *tgapi.Client
	Tasks *tasks.Manager

	mu         sync.Mutex
	steps      map[int64]stepState
	rateLimits map[string]time.Time
	groupCache map[int64]groupCacheEntry
}

func NewRouter(cfg *config.Config, store *db.Store, eng *vpn.Engine, tg *tgapi.Client, tm *tasks.Manager) *Router {
	r := &Router{
		Cfg:        cfg,
		Store:      store,
		VPN:        eng,
		TG:         tg,
		Tasks:      tm,
		steps:      make(map[int64]stepState),
		rateLimits: make(map[string]time.Time),
		groupCache: make(map[int64]groupCacheEntry),
	}
	if tg != nil {
		tg.UpdateSink = r.HandleUpdate
	}
	return r
}

func (r *Router) SetGroupMemberCacheForTest(uid int64, member bool, ttl time.Duration) {
	r.mu.Lock()
	r.groupCache[uid] = groupCacheEntry{member: member, expires: time.Now().Add(ttl)}
	r.mu.Unlock()
}

func (r *Router) allowRate(key string, uid int64, sec int) bool {
	full := fmt.Sprintf("%s:%d", key, uid)
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rateLimits) > 2000 {
		r.rateLimits = make(map[string]time.Time)
	}
	if last, ok := r.rateLimits[full]; ok && now.Sub(last) < time.Duration(sec)*time.Second {
		return false
	}
	r.rateLimits[full] = now
	return true
}

func (r *Router) checkGroupMember(uid int64) bool {
	if r.Cfg.GroupChatID == 0 || r.Cfg.IsAdmin(uid) {
		return true
	}
	now := time.Now()
	r.mu.Lock()
	if c, ok := r.groupCache[uid]; ok && now.Before(c.expires) {
		r.mu.Unlock()
		return c.member
	}
	r.mu.Unlock()

	isMember := false
	if r.TG != nil {
		if st, err := r.TG.GetChatMemberStatus(r.Cfg.GroupChatID, uid); err == nil {
			isMember = st == "member" || st == "administrator" || st == "creator"
		}
	}
	ttl := 30 * time.Second
	if isMember {
		ttl = 5 * time.Minute
	}
	r.mu.Lock()
	if len(r.groupCache) > 2000 {
		r.groupCache = make(map[int64]groupCacheEntry)
	}
	r.groupCache[uid] = groupCacheEntry{member: isMember, expires: now.Add(ttl)}
	r.mu.Unlock()
	return isMember
}

// AboutText renders the system version & developer card matching handlers/client.py:_about_text.
func (r *Router) AboutText() string {
	devName := html.EscapeString(r.Cfg.DeveloperName)
	devURL := html.EscapeString(r.Cfg.DeveloperURL)
	return fmt.Sprintf(
		"ℹ️ <b>О системе %s</b>\n────────────────────\n📦 Версия бота: <code>v%s</code>\n👨‍💻 Разработчик: <a href='%s'>%s</a>\n🔗 Ссылка: <a href='%s'>%s</a>\n📄 Лицензия: <code>AGPL-3.0</code>\n────────────────────\n<i>Управление AmneziaWG / Xray VPN и WebApp CRM.</i>",
		html.EscapeString(r.Cfg.ProjectName),
		html.EscapeString(r.Cfg.Version),
		devURL, devName, devURL, devURL,
	)
}

func (r *Router) clientWebAppURL() string {
	wh := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")
	if wh == "" {
		return ""
	}
	return wh + "/client"
}

func (r *Router) clientInlineMenu() tgapi.InlineKeyboardMarkup {
	var rows [][]tgapi.InlineKeyboardButton
	if appURL := r.clientWebAppURL(); appURL != "" {
		rows = append(rows, []tgapi.InlineKeyboardButton{{Text: "🌐 Открыть личный кабинет", WebApp: &tgapi.WebApp{URL: appURL}}})
	}
	rows = append(rows,
		[]tgapi.InlineKeyboardButton{{Text: "💳 Оплатить / Продлить", CallbackData: "client_pay"}},
		[]tgapi.InlineKeyboardButton{
			{Text: "➕ Запросить устр-во (Скоро)", CallbackData: "client_req_device"},
			{Text: "✏️ Переименовать", CallbackData: "client_rename_list"},
		},
		[]tgapi.InlineKeyboardButton{
			{Text: "🛠 Инструкция", CallbackData: "client_howto"},
			{Text: "❓ Поддержка", CallbackData: "client_support"},
		},
		[]tgapi.InlineKeyboardButton{{Text: "ℹ️ О боте", CallbackData: "client_about"}},
	)
	return tgapi.InlineKeyboardMarkup{InlineKeyboard: rows}
}

func leadingFlag(s string) string {
	clean := strings.TrimSpace(s)
	if clean == "" {
		return ""
	}
	tok := strings.Fields(clean)[0]
	if r, _ := utf8.DecodeRuneInString(tok); r != utf8.RuneError && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		return tok + " "
	}
	return ""
}

func nodeFlagOrGlobe(s string) string {
	f := strings.TrimSpace(leadingFlag(s))
	if f == "" {
		return "🌐"
	}
	return f
}

func deviceNameDisplay(ip, clientAlias, protocol string) string {
	octs := strings.Split(ip, ".")
	last := octs[len(octs)-1]
	base := clientAlias
	if base == "" {
		base = "Конфигурация #" + last
	}
	return fmt.Sprintf("%s%s (#%s)", leadingFlag(protocol), base, last)
}

func floorDays(d time.Duration) int {
	return int(math.Floor(d.Hours() / 24.0))
}

func (r *Router) accountStatusText(tgUserID int64, username string) string {
	devices, _ := r.Store.GetDevicesByTGID(tgUserID)
	if len(devices) == 0 {
		return "⚠️ Профиль не найден. Обратитесь к администратору."
	}
	paid := devices[0].PaidUntil
	anyPunished := false
	for _, d := range devices {
		if d.SpeedLimit == "punish" {
			anyPunished = true
			break
		}
	}
	statusNet := "❓ Не задана"
	dateLine := ""
	if paid != "" {
		if exp, err := db.ParsePaidUntil(paid); err == nil {
			if exp.Year() >= 2099 {
				statusNet = "🟢 Активен (Бессрочный)"
			} else {
				dl := floorDays(time.Until(exp))
				expStr := exp.Format("02.01.2006")
				if dl > 0 {
					if anyPunished {
						statusNet = "🔴 Ограничен"
					} else {
						statusNet = "🟢 Активен"
					}
					dateLine = fmt.Sprintf("📅 Оплачено до: <b>%s</b> (осталось %d дн.)", expStr, dl)
				} else {
					statusNet = "🔴 Просрочен"
					dateLine = fmt.Sprintf("📅 Истекло: <b>%s</b> (просрочено %d дн.)", expStr, -dl)
				}
			}
		} else {
			statusNet = "⚠️ Ошибка"
		}
	}

	stats := r.VPN.GetVPNStats(false)
	byIP := make(map[string]vpn.PeerStat, len(stats))
	for _, st := range stats {
		byIP[st.IP] = st
	}
	var devRows []string
	for _, d := range devices {
		dot := "🔹"
		proto := d.Protocol
		if st, ok := byIP[d.IPAddress]; ok {
			dot = st.OnlineEmoji
			if dot == "⚫" {
				dot = "⚪"
			}
			if proto == "" {
				proto = st.ServerAlias
			}
		}
		devRows = append(devRows, fmt.Sprintf("%s %s", dot, html.EscapeString(deviceNameDisplay(d.IPAddress, d.ClientAlias, proto))))
	}

	lines := []string{
		fmt.Sprintf("🛡 <b>Личный кабинет %s</b>", html.EscapeString(r.Cfg.ProjectName)),
		"────────────────────",
		fmt.Sprintf("👤 Аккаунт: %s", html.EscapeString(username)),
		fmt.Sprintf("📡 Статус: %s", statusNet),
	}
	if dateLine != "" {
		lines = append(lines, dateLine)
	}
	devURL := html.EscapeString(r.Cfg.DeveloperURL)
	devName := html.EscapeString(r.Cfg.DeveloperName)
	lines = append(lines,
		"",
		"📱 <b>Ваши устройства:</b>",
		strings.Join(devRows, "\n"),
		"────────────────────",
		"Выберите действие или откройте веб-кабинет:",
		fmt.Sprintf("🛠 <code>v%s</code> · Разработчик: <a href='%s'>%s</a>", html.EscapeString(r.Cfg.Version), devURL, devName),
	)
	return strings.Join(lines, "\n")
}

func (r *Router) HandleUpdate(u tgapi.Update) {
	if u.CallbackQuery != nil {
		r.handleCallback(u.CallbackQuery)
		return
	}
	if u.Message != nil {
		r.handleMessage(u.Message)
	}
}

func userDisplayTag(u *tgapi.User) string {
	if u == nil {
		return "Клиент"
	}
	if u.Username != "" {
		return "@" + u.Username
	}
	if u.FirstName != "" {
		return u.FirstName
	}
	return fmt.Sprintf("ID:%d", u.ID)
}

func (r *Router) handleMessage(m *tgapi.Message) {
	if m.From == nil {
		return
	}
	uid := m.From.ID
	chatID := m.Chat.ID
	txt := strings.TrimSpace(m.Text)

	// Check pending step first
	r.mu.Lock()
	st, hasStep := r.steps[chatID]
	if hasStep {
		delete(r.steps, chatID)
	}
	r.mu.Unlock()

	if hasStep {
		if txt == "👤 Профиль" || txt == "/start" {
			// cancel step and fall through
		} else {
			r.handleStep(m, st)
			return
		}
	}

	if !r.checkGroupMember(uid) {
		if m.Chat.Type == "private" {
			_, _ = r.TG.SendMessage(chatID, "⛔ Доступ запрещён.\nВы не состоите в закрытой группе.", nil)
		}
		return
	}

	// Admin commands
	if r.Cfg.IsAdmin(uid) {
		switch {
		case strings.HasPrefix(txt, "/start"), txt == "🔄 Сводка", txt == "📡 Серверы", txt == "🛠 Сервис":
			if strings.HasPrefix(txt, "/start") {
				if wh := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/"); wh != "" {
					_ = r.TG.SetChatMenuButton(chatID, "Web-Панель", fmt.Sprintf("%s?t=%d", wh, time.Now().Unix()))
				}
			}
			dash, markup := r.buildAdminDashboard()
			_, _ = r.TG.SendMessage(chatID, dash, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: markup, DisableWebPagePreview: true})
			return
		case txt == "💾 Бэкап БД", txt == "💾 Бэкап сейчас", strings.HasPrefix(txt, "/backup"):
			_, _ = r.TG.SendMessage(chatID, "📦 Собираю зашифрованный бэкап базы данных...", nil)
			tasks.SendBackupArchive(r.Cfg, r.TG, chatID, "📦 <b>Ручной бэкап</b>")
			r.Store.LogAudit("BACKUP", nil, nil, &uid)
			return
		case strings.HasPrefix(txt, "/cf"), strings.HasPrefix(txt, "/vless"):
			r.sendCFVless(chatID)
			return
		case strings.HasPrefix(txt, "/sync"):
			msgID, _ := r.TG.SendMessage(chatID, "⏳ Выполняю синхронизацию БД с серверами VPN...", nil)
			res := r.VPN.SyncDBWithVPNPeers()
			r.VPN.AutoApplyQoS()
			det := fmt.Sprintf("added=%v,cleaned=%v", res["added"], res["cleaned"])
			r.Store.LogAudit("SYNC_DB", nil, &det, &uid)
			_ = r.TG.EditMessageText(chatID, msgID, fmt.Sprintf(
				"✅ <b>Синхронизация завершена!</b>\n\n📥 Добавлено новых пиров: <b>%v</b>\n🗑 Удалено фантомных записей: <b>%v</b>\n👥 Всего активных абонентов: <b>%v</b>",
				res["added"], res["cleaned"], res["total_active"],
			), &tgapi.SendOptions{ParseMode: "HTML"})
			return
		case strings.HasPrefix(txt, "/bind"):
			fields := strings.Fields(txt)
			if len(fields) != 3 {
				_, _ = r.TG.SendMessage(chatID, "ℹ️ Использование: `/bind <IP> <TG_ID>`", &tgapi.SendOptions{ParseMode: "Markdown"})
				return
			}
			ip := fields[1]
			tgID, err := strconv.ParseInt(fields[2], 10, 64)
			if !vpn.ValidateVPNIP(ip, r.Cfg.VPNSubnet) || err != nil {
				_, _ = r.TG.SendMessage(chatID, "⛔ Невалидный VPN IP или TG_ID.", nil)
				return
			}
			_ = r.Store.BindTGToIP(ip, tgID)
			det := fmt.Sprintf("tg_id=%d", tgID)
			r.Store.LogAudit("BIND", &ip, &det, &uid)
			_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✅ IP `%s` привязан к TG ID `%d`.", ip, tgID), &tgapi.SendOptions{ParseMode: "Markdown"})
			return
		case strings.HasPrefix(txt, "/link"):
			r.handleAdminLinkCmd(chatID, uid, txt)
			return
		case strings.HasPrefix(txt, "/search"):
			q := strings.TrimSpace(strings.TrimPrefix(txt, "/search"))
			if q == "" {
				_, _ = r.TG.SendMessage(chatID, "ℹ️ `/search <имя или IP>`", &tgapi.SendOptions{ParseMode: "Markdown"})
				return
			}
			r.runAdminSearch(chatID, q)
			return
		case txt == "🔍 Поиск":
			_, _ = r.TG.SendMessage(chatID, "🔍 Введите имя или часть IP для поиска:", nil)
			r.mu.Lock()
			r.steps[chatID] = stepState{kind: "admin_search"}
			r.mu.Unlock()
			return
		case strings.HasPrefix(txt, "/widget"):
			msgID, err := r.TG.SendMessage(chatID, "⏳ Запуск мониторинга...", nil)
			if err == nil {
				tasks.WidgetSave(r.Cfg.DataDir, chatID, msgID)
				_ = r.TG.PinChatMessage(chatID, msgID)
				_, _ = r.TG.SendMessage(chatID, "✅ Виджет создан. Обновление каждые 30 сек.", nil)
			}
			return
		case strings.HasPrefix(txt, "/about"):
			_, _ = r.TG.SendMessage(chatID, r.AboutText(), &tgapi.SendOptions{ParseMode: "HTML", DisableWebPagePreview: true})
			return
		}
		return
	}

	// Client commands
	if m.Chat.Type != "private" {
		if strings.HasPrefix(txt, "/start") || txt == "👤 Профиль" {
			_ = r.TG.DeleteMessage(chatID, m.MessageID)
		}
		return
	}
	switch {
	case strings.HasPrefix(txt, "/start"):
		u, _ := r.Store.GetUserByTGID(uid)
		if u == nil {
			fName := strings.TrimSpace(m.From.FirstName + " " + m.From.LastName)
			if fName == "" {
				fName = "Без имени"
			}
			uName := ""
			if m.From.Username != "" {
				uName = "@" + m.From.Username
			}
			_ = r.Store.AddPendingTGUser(uid, fName, uName)
			var rm any = tgapi.ReplyKeyboardMarkup{
				Keyboard:       [][]tgapi.KeyboardButton{{{Text: "👤 Профиль"}}},
				ResizeKeyboard: true,
			}
			if appURL := r.clientWebAppURL(); appURL != "" {
				rm = tgapi.InlineKeyboardMarkup{
					InlineKeyboard: [][]tgapi.InlineKeyboardButton{{{Text: "🌐 Открыть кабинет", WebApp: &tgapi.WebApp{URL: appURL}}}},
				}
			}
			_, _ = r.TG.SendMessage(chatID, fmt.Sprintf(
				"👋 <b>Привет, %s!</b>\n\nВаш профиль ещё не привязан к VPN.\nПередайте администратору ваш ID: <code>%d</code>\n\nКак только доступ будет настроен, нажмите /start снова.",
				html.EscapeString(fName), uid,
			), &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: rm})
			return
		}
		if appURL := r.clientWebAppURL(); appURL != "" {
			_ = r.TG.SetChatMenuButton(chatID, "Кабинет", appURL)
		}
		_, _ = r.TG.SendMessage(chatID, r.accountStatusText(uid, userDisplayTag(m.From)),
			&tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: r.clientInlineMenu(), DisableWebPagePreview: true})
	case txt == "👤 Профиль":
		if !r.allowRate("profile", uid, 3) {
			return
		}
		u, _ := r.Store.GetUserByTGID(uid)
		if u == nil {
			_, _ = r.TG.SendMessage(chatID, "⛔ Профиль не найден. Напишите /start.", nil)
			return
		}
		_, _ = r.TG.SendMessage(chatID, r.accountStatusText(uid, userDisplayTag(m.From)),
			&tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: r.clientInlineMenu(), DisableWebPagePreview: true})
	case strings.HasPrefix(txt, "/about"):
		_, _ = r.TG.SendMessage(chatID, r.AboutText(), &tgapi.SendOptions{ParseMode: "HTML", DisableWebPagePreview: true})
	default:
		if strings.HasPrefix(txt, "/") {
			return
		}
		if !r.allowRate("ticket_relay", uid, 2) {
			return
		}
		r.relayClientTicketMessage(m)
	}
}

func (r *Router) handleStep(m *tgapi.Message, st stepState) {
	chatID := m.Chat.ID
	uid := m.From.ID
	switch st.kind {
	case "admin_search":
		if r.Cfg.IsAdmin(uid) {
			r.runAdminSearch(chatID, strings.TrimSpace(m.Text))
		}
	case "rename":
		ip := st.target
		devs, _ := r.Store.GetDevicesByTGID(uid)
		owned := false
		for _, d := range devs {
			if d.IPAddress == ip {
				owned = true
				break
			}
		}
		if !vpn.ValidateVPNIP(ip, r.Cfg.VPNSubnet) || !owned {
			_, _ = r.TG.SendMessage(chatID, "⛔ Ошибка доступа: устройство не принадлежит вашему профилю.", nil)
			return
		}
		clean := vpn.SanitizeAlias(m.Text)
		_, _ = r.Store.UpdateUserField(ip, "client_alias", clean)
		det := "new_client_alias=" + clean
		r.Store.LogAudit("CLIENT_RENAME", &ip, &det, nil)
		_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✅ Устройство переименовано в <b>%s</b>!", html.EscapeString(clean)), &tgapi.SendOptions{ParseMode: "HTML"})
		_, _ = r.TG.SendMessage(chatID, r.accountStatusText(uid, userDisplayTag(m.From)),
			&tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: r.clientInlineMenu(), DisableWebPagePreview: true})
	case "receipt":
		tgID, _ := strconv.ParseInt(st.target, 10, 64)
		if len(m.Photo) == 0 && m.Document == nil {
			_, _ = r.TG.SendMessage(chatID, "⚠️ Пожалуйста, пришлите именно <b>фото</b> или скриншот чека (не текст).\n<i>(Или нажмите «👤 Профиль» / «/start» для отмены)</i>", &tgapi.SendOptions{ParseMode: "HTML"})
			r.mu.Lock()
			r.steps[chatID] = st
			r.mu.Unlock()
			return
		}
		devs, _ := r.Store.GetDevicesByTGID(tgID)
		expStr := "—"
		if len(devs) > 0 && devs[0].PaidUntil != "" {
			if exp, err := db.ParsePaidUntil(devs[0].PaidUntil); err == nil {
				expStr = exp.Format("02.01.2006")
			} else {
				expStr = devs[0].PaidUntil
			}
		}
		fName := strings.TrimSpace(m.From.FirstName + " " + m.From.LastName)
		uname := userDisplayTag(m.From)
		caption := fmt.Sprintf("🧾 <b>Новый чек на оплату</b>\n\n👤 %s (%s)\n🆔 TG ID: <code>%d</code>\n📱 Устройств: <b>%d</b>\n📅 Текущий срок: <code>%s</code>",
			html.EscapeString(fName), html.EscapeString(uname), tgID, len(devs), html.EscapeString(expStr))
		markup := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "✅ Подтвердить +1 месяц", CallbackData: fmt.Sprintf("pay_ok|%d|30", tgID)}},
				{{Text: "✅ Подтвердить +3 месяца", CallbackData: fmt.Sprintf("pay_ok|%d|90", tgID)}},
				{{Text: "❌ Отклонить", CallbackData: fmt.Sprintf("pay_no|%d", tgID)}},
			},
		}
		for _, aid := range r.Cfg.AdminIDs {
			if len(m.Photo) > 0 {
				_ = r.TG.ForwardFileID("sendPhoto", "photo", aid, m.Photo[len(m.Photo)-1].FileID, caption, "HTML", markup)
			} else if m.Document != nil {
				_ = r.TG.ForwardFileID("sendDocument", "document", aid, m.Document.FileID, caption, "HTML", markup)
			}
		}
		_, _ = r.TG.SendMessage(chatID, "✅ <b>Чек успешно отправлен!</b>\n\nАдминистратор проверит его в ближайшее время.", &tgapi.SendOptions{ParseMode: "HTML"})
		det := fmt.Sprintf("tg_id=%d, devices=%d", tgID, len(devs))
		r.Store.LogAudit("CHECK_SENT", nil, &det, nil)
	case "admin_reply":
		if !r.Cfg.IsAdmin(uid) {
			return
		}
		targetTG, _ := strconv.ParseInt(st.target, 10, 64)
		var foundIP string
		if m.Text != "" {
			if sub := confAddrRe.FindStringSubmatch(m.Text); len(sub) == 2 {
				foundIP = sub[1]
			}
			_, _ = r.TG.SendMessage(targetTG, "📩 <b>Сообщение от администратора:</b>\n\n"+html.EscapeString(m.Text), &tgapi.SendOptions{ParseMode: "HTML"})
		} else if m.Document != nil {
			_ = r.TG.ForwardFileID("sendDocument", "document", targetTG, m.Document.FileID, "📩 <b>Файл от администратора:</b>\n\n"+html.EscapeString(m.Caption), "HTML", nil)
		} else if len(m.Photo) > 0 {
			_ = r.TG.ForwardFileID("sendPhoto", "photo", targetTG, m.Photo[len(m.Photo)-1].FileID, "📩 <b>Фото от администратора:</b>\n\n"+html.EscapeString(m.Caption), "HTML", nil)
		}
		if openList, err := r.Store.GetTickets("open"); err == nil {
			for _, t := range openList {
				if t.TGUserID != nil && *t.TGUserID == targetTG {
					repTxt := m.Text
					if repTxt == "" {
						repTxt = m.Caption
					}
					if repTxt == "" {
						repTxt = "(Файл/медиа от администратора)"
					}
					_ = r.Store.ReplyTicket(t.ID, repTxt)
					break
				}
			}
		}
		if foundIP != "" && vpn.ValidateVPNIP(foundIP, r.Cfg.VPNSubnet) {
			_ = r.Store.BindTGToIP(foundIP, targetTG)
			devs, _ := r.Store.GetDevicesByTGID(targetTG)
			for _, d := range devs {
				if d.IPAddress != foundIP && d.PaidUntil != "" {
					_, _ = r.Store.UpdateUserField(foundIP, "paid_until", d.PaidUntil)
					base := d.Alias
					if base == "" {
						base = "Пользователь"
					}
					_, _ = r.Store.UpdateUserField(foundIP, "alias", base+" (Доп)")
					break
				}
			}
			_, _ = r.TG.SendMessage(chatID, fmt.Sprintf("✅ Ответ отправлен и IP <code>%s</code> автоматически привязан!", html.EscapeString(foundIP)), &tgapi.SendOptions{ParseMode: "HTML"})
		} else {
			_, _ = r.TG.SendMessage(chatID, "✅ Ответ успешно отправлен!", nil)
		}
	}
}

func (r *Router) relayClientTicketMessage(m *tgapi.Message) {
	uid := m.From.ID
	uname := userDisplayTag(m.From)
	txt := m.Text
	if txt == "" {
		txt = m.Caption
	}
	if txt == "" {
		txt = "Медиафайл"
	}
	hadOpen := false
	if openList, err := r.Store.GetTickets("open"); err == nil {
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == uid {
				hadOpen = true
				break
			}
		}
	}
	tid, _ := r.Store.CreateTicket(uid, uname, txt)
	markup := tgapi.InlineKeyboardMarkup{
		InlineKeyboard: [][]tgapi.InlineKeyboardButton{
			{{Text: "❌ Закрыть", CallbackData: fmt.Sprintf("admin_close_ticket|%d", uid)}},
			{{Text: "💬 Ответить (Telegram)", CallbackData: fmt.Sprintf("admin_reply_ticket|%d", uid)}},
		},
	}
	hdr := fmt.Sprintf("🎟 <b>Тикет #%d | %s</b> (<code>%d</code>)\n", tid, html.EscapeString(uname), uid)
	sentOK := false
	for _, aid := range r.Cfg.AdminIDs {
		if m.Text != "" {
			if _, err := r.TG.SendMessage(aid, hdr+"\n💬 "+html.EscapeString(m.Text), &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: markup}); err == nil {
				sentOK = true
			}
		} else if len(m.Photo) > 0 {
			if r.TG.ForwardFileID("sendPhoto", "photo", aid, m.Photo[len(m.Photo)-1].FileID, hdr+"\n💬 "+html.EscapeString(m.Caption), "HTML", markup) == nil {
				sentOK = true
			}
		} else if m.Document != nil {
			if r.TG.ForwardFileID("sendDocument", "document", aid, m.Document.FileID, hdr+"\n💬 "+html.EscapeString(m.Caption), "HTML", markup) == nil {
				sentOK = true
			}
		}
	}
	if sentOK && !hadOpen {
		_, _ = r.TG.SendMessage(m.Chat.ID, "📩 Ваш тикет создан и отправлен в поддержку! Ожидайте ответа администратора.", nil)
	}
}

func (r *Router) handleCallback(c *tgapi.CallbackQuery) {
	uid := c.From.ID
	data := c.Data
	var chatID int64
	var msgID int
	if c.Message != nil {
		chatID = c.Message.Chat.ID
		msgID = c.Message.MessageID
	}

	// Admin-only callbacks
	if strings.HasPrefix(data, "admin_") || strings.HasPrefix(data, "pay_ok|") || strings.HasPrefix(data, "pay_no|") ||
		strings.HasPrefix(data, "menu_") || strings.HasPrefix(data, "analysis_chart|") || strings.HasPrefix(data, "journal|") ||
		strings.HasPrefix(data, "page|") || strings.HasPrefix(data, "filter|") || strings.HasPrefix(data, "client_stats|") ||
		strings.HasPrefix(data, "restart_") || data == "cancel_action" {
		if !r.Cfg.IsAdmin(uid) {
			_ = r.TG.AnswerCallbackQuery(c.ID, "⛔ Нет доступа.", true)
			return
		}
		r.handleAdminCallback(c, chatID, msgID)
		return
	}

	// Client callbacks (check group membership)
	if !r.checkGroupMember(uid) {
		_ = r.TG.AnswerCallbackQuery(c.ID, "⛔ Доступ запрещён.\nВы не состоите в закрытой группе.", true)
		return
	}

	switch {
	case data == "client_back_home":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		if u, _ := r.Store.GetUserByTGID(uid); u != nil {
			txt := r.accountStatusText(uid, userDisplayTag(&c.From))
			if r.TG.EditMessageText(chatID, msgID, txt, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: r.clientInlineMenu()}) != nil {
				_, _ = r.TG.SendMessage(chatID, txt, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: r.clientInlineMenu()})
			}
		}
	case data == "client_about":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		back := tgapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgapi.InlineKeyboardButton{{{Text: "◀️ Назад в кабинет", CallbackData: "client_back_home"}}}}
		if r.TG.EditMessageText(chatID, msgID, r.AboutText(), &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: back}) != nil {
			_, _ = r.TG.SendMessage(chatID, r.AboutText(), &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: back})
		}
	case data == "client_howto":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		back := tgapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgapi.InlineKeyboardButton{{{Text: "◀️ Назад в кабинет", CallbackData: "client_back_home"}}}}
		howto := "🛠 <b>Инструкция по подключению:</b>\n\n" +
			"1️⃣ Установите приложение AmneziaVPN\n" +
			"   🍏 iOS: <a href='https://apps.apple.com/us/app/amneziavpn/id1600529900'>AmneziaVPN</a>\n" +
			"   🤖 Android: <a href='https://play.google.com/store/apps/details?id=org.amnezia.vpn'>Google Play</a> | <a href='https://github.com/amnezia-vpn/amnezia-client'>GitHub (APK)</a>\n" +
			"   💻 ПК: <a href='https://amnezia.org/'>Windows / macOS</a>\n\n" +
			"2️⃣ Откройте приложение → «➕» → «Импорт из файла или QR»\n\n" +
			"3️⃣ Используйте конфиг, выданный администратором\n\n" +
			"4️⃣ Нажмите «Подключить» — готово!"
		if r.TG.EditMessageText(chatID, msgID, howto, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: back}) != nil {
			_, _ = r.TG.SendMessage(chatID, howto, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: back})
		}
	case data == "client_pay":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		if u, _ := r.Store.GetUserByTGID(uid); u == nil {
			_, _ = r.TG.SendMessage(chatID, "⛔ Профиль не найден. Напишите /start.", nil)
			return
		}
		bank := r.Store.GetSetting("payment_bank", r.Cfg.DefaultPaymentBank)
		det := r.Store.GetSetting("payment_details", r.Cfg.DefaultPaymentDetails)
		amt := r.Store.GetSetting("payment_amount", r.Cfg.DefaultPaymentAmount)
		_, _ = r.TG.SendMessage(chatID, fmt.Sprintf(
			"💳 <b>Оплата подписки</b>\n\n🏦 Банк: %s\n📱 Номер: <code>%s</code>\n\n💰 Стоимость: <code>%s</code>\n\nПосле оплаты пришлите <b>фото чека</b> прямо в этот чат.\n<i>(Или нажмите «👤 Профиль» для отмены)</i>",
			html.EscapeString(bank), html.EscapeString(det), html.EscapeString(amt),
		), &tgapi.SendOptions{ParseMode: "HTML"})
		r.mu.Lock()
		r.steps[chatID] = stepState{kind: "receipt", target: strconv.FormatInt(uid, 10)}
		r.mu.Unlock()
	case data == "client_req_device":
		_ = r.TG.AnswerCallbackQuery(c.ID, "⏳ Функция автоматического выпуска новых конфигураций находится в разработке.\n\nДля подключения дополнительного устройства обратитесь в поддержку.", true)
	case data == "client_rename_list":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		devs, _ := r.Store.GetDevicesByTGID(uid)
		if len(devs) == 0 {
			_, _ = r.TG.SendMessage(chatID, "У вас нет активных устройств.", nil)
			return
		}
		if len(devs) == 1 {
			r.askNewDeviceName(chatID, devs[0].IPAddress)
			return
		}
		var rows [][]tgapi.InlineKeyboardButton
		for _, d := range devs {
			rows = append(rows, []tgapi.InlineKeyboardButton{{
				Text:         deviceNameDisplay(d.IPAddress, d.ClientAlias, d.Protocol),
				CallbackData: "client_rename_do|" + d.IPAddress,
			}})
		}
		rows = append(rows, []tgapi.InlineKeyboardButton{{Text: "◀️ Назад в кабинет", CallbackData: "client_back_home"}})
		_ = r.TG.EditMessageText(chatID, msgID, "✏️ Выберите устройство для переименования:", &tgapi.SendOptions{ReplyMarkup: tgapi.InlineKeyboardMarkup{InlineKeyboard: rows}})
	case strings.HasPrefix(data, "client_rename_do|"):
		_, ip, _ := strings.Cut(data, "|")
		devs, _ := r.Store.GetDevicesByTGID(uid)
		owned := false
		for _, d := range devs {
			if d.IPAddress == ip {
				owned = true
				break
			}
		}
		if !vpn.ValidateVPNIP(ip, r.Cfg.VPNSubnet) || !owned {
			_ = r.TG.AnswerCallbackQuery(c.ID, "⛔ Устройство не найдено или не принадлежит вам.", true)
			return
		}
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		r.askNewDeviceName(chatID, ip)
	case data == "client_support":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		openList, _ := r.Store.GetTickets("open")
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == uid {
				rm := tgapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgapi.InlineKeyboardButton{{{Text: "✅ Проблема решена", CallbackData: "client_close_ticket"}}}}
				_, _ = r.TG.SendMessage(chatID, "🎟 <b>У вас уже есть открытый тикет</b>\n\nПросто пишите свои сообщения прямо сюда — администратор их видит.", &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: rm})
				return
			}
		}
		uname := userDisplayTag(&c.From)
		admRM := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "❌ Закрыть тикет", CallbackData: fmt.Sprintf("admin_close_ticket|%d", uid)}},
				{{Text: "💬 Ответить", CallbackData: fmt.Sprintf("admin_reply_ticket|%d", uid)}},
			},
		}
		for _, aid := range r.Cfg.AdminIDs {
			_, _ = r.TG.SendMessage(aid, fmt.Sprintf("🎟️ <b>Новый тикет поддержки открыт!</b>\n\n👤 Клиент: %s\n🆔 TG ID: <code>%d</code>", html.EscapeString(uname), uid),
				&tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: admRM})
		}
		cliRM := tgapi.InlineKeyboardMarkup{InlineKeyboard: [][]tgapi.InlineKeyboardButton{{{Text: "✅ Проблема решена", CallbackData: "client_close_ticket"}}}}
		_, _ = r.TG.SendMessage(chatID, "🎟 <b>Тикет открыт!</b>\n\nПишите свои сообщения прямо в этот чат — администратор всё видит.", &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: cliRM})
		det := fmt.Sprintf("tg_id=%d", uid)
		r.Store.LogAudit("SUPPORT_TICKET_OPEN", nil, &det, nil)
	case data == "client_close_ticket":
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		_ = r.TG.EditMessageReplyMarkup(chatID, msgID, nil)
		openList, _ := r.Store.GetTickets("open")
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == uid {
				_ = r.Store.CloseTicket(t.ID)
			}
		}
		_, _ = r.TG.SendMessage(chatID, "✅ <b>Тикет закрыт!</b>\n\nРады, что смогли помочь.", &tgapi.SendOptions{ParseMode: "HTML"})
		for _, aid := range r.Cfg.AdminIDs {
			_, _ = r.TG.SendMessage(aid, fmt.Sprintf("✅ <b>Тикет закрыт клиентом</b> (ID: <code>%d</code>).", uid), &tgapi.SendOptions{ParseMode: "HTML"})
		}
		det := fmt.Sprintf("tg_id=%d, closed_by=client", uid)
		r.Store.LogAudit("SUPPORT_TICKET_CLOSE", nil, &det, nil)
	}
}

func (r *Router) askNewDeviceName(chatID int64, ip string) {
	_, _ = r.TG.SendMessage(chatID, "✏️ <b>Введите новое название для устройства</b>\n<i>(Например: Мой iPhone, Рабочий ноут, Роутер)</i>:", &tgapi.SendOptions{ParseMode: "HTML"})
	r.mu.Lock()
	r.steps[chatID] = stepState{kind: "rename", target: ip}
	r.mu.Unlock()
}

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
		r.mu.Lock()
		r.steps[chatID] = stepState{kind: "admin_reply", target: idStr}
		r.mu.Unlock()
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
					_ = exec.Command("docker", "restart", nc.Name).Run()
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

// RunPolling runs Telegram Long Polling with exponential backoff (5s..300s) until ctx is cancelled.
func (r *Router) RunPolling(ctx context.Context) {
	if r.TG == nil {
		return
	}
	_ = r.TG.DeleteWebhook()
	var offset int64
	backoff := 5 * time.Second
	const maxBackoff = 300 * time.Second

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		ups, err := r.TG.GetUpdates(ctx, offset, 25)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		backoff = 5 * time.Second
		for _, u := range ups {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			r.HandleUpdate(u)
		}
	}
}
