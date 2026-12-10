package bot

import (
	"context"
	"fmt"
	"html"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tasks"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

var confAddrRe = regexp.MustCompile(`Address\s*=\s*([0-9.]+)(?:/[0-9]+)?`)

type stepState struct {
	kind      string // "receipt", "rename", "admin_reply", "admin_search"
	target    string // ip or tg_id
	expiresAt time.Time
}

const stepTTL = 30 * time.Minute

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

func (r *Router) setStep(chatID int64, kind, target string) {
	now := time.Now()
	r.mu.Lock()
	if len(r.steps) > 64 {
		for k, v := range r.steps {
			if now.After(v.expiresAt) {
				delete(r.steps, k)
			}
		}
	}
	r.steps[chatID] = stepState{kind: kind, target: target, expiresAt: now.Add(stepTTL)}
	r.mu.Unlock()
}

func (r *Router) popStep(chatID int64) (stepState, bool) {
	now := time.Now()
	r.mu.Lock()
	st, ok := r.steps[chatID]
	if ok {
		delete(r.steps, chatID)
	}
	r.mu.Unlock()
	if !ok || (!st.expiresAt.IsZero() && now.After(st.expiresAt)) {
		return stepState{}, false
	}
	return st, true
}

func (r *Router) clientInlineMenu() tgapi.InlineKeyboardMarkup {
	if appURL := r.clientWebAppURL(); appURL != "" {
		return tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "🌐 Открыть личный кабинет", WebApp: &tgapi.WebApp{URL: appURL}}},
			},
		}
	}
	return tgapi.InlineKeyboardMarkup{
		InlineKeyboard: [][]tgapi.InlineKeyboardButton{
			{{Text: "❓ Поддержка", CallbackData: "client_support"}},
		},
	}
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
	st, hasStep := r.popStep(chatID)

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
			r.setStep(chatID, "admin_search", "")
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
			r.setStep(chatID, st.kind, st.target)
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
	case data == "client_about", data == "client_howto", data == "client_pay", data == "client_req_device", data == "client_rename_list", strings.HasPrefix(data, "client_rename_do|"):
		_ = r.TG.AnswerCallbackQuery(c.ID, "", false)
		if appURL := r.clientWebAppURL(); appURL != "" {
			_, _ = r.TG.SendMessage(chatID, "🌐 Все действия (оплата, устройства, инструкции и поддержка) доступны в <b>Личном кабинете</b>:", &tgapi.SendOptions{
				ParseMode:   "HTML",
				ReplyMarkup: r.clientInlineMenu(),
			})
			return
		}
		_, _ = r.TG.SendMessage(chatID, "🌐 Личный кабинет временно недоступен. Напишите в поддержку через кнопку ниже.", &tgapi.SendOptions{
			ReplyMarkup: r.clientInlineMenu(),
		})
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
