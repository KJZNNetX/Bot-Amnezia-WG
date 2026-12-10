package webapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

// --- Client Mini App handlers ---

const maxReceiptBytes = 10 * 1024 * 1024

var allowedReceiptTypes = map[string]bool{
	"image/jpeg":      true,
	"image/jpg":       true,
	"image/png":       true,
	"image/webp":      true,
	"image/heic":      true,
	"application/pdf": true,
}

func detectReceiptSignature(raw []byte) string {
	if bytes.HasPrefix(raw, []byte("%PDF-")) {
		return "pdf"
	}
	if bytes.HasPrefix(raw, []byte{0xff, 0xd8, 0xff}) {
		return "image"
	}
	if bytes.HasPrefix(raw, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image"
	}
	if len(raw) >= 6 && (string(raw[:6]) == "GIF87a" || string(raw[:6]) == "GIF89a") {
		return "image"
	}
	if len(raw) >= 12 && string(raw[:4]) == "RIFF" && string(raw[8:12]) == "WEBP" {
		return "image"
	}
	if len(raw) >= 12 && string(raw[4:8]) == "ftyp" {
		switch string(raw[8:12]) {
		case "heic", "heix", "hevc", "mif1", "msf1":
			return "image"
		}
	}
	return ""
}

func clientDisplayName(c *ClientPrincipal) (string, string) {
	full := strings.TrimSpace(strings.TrimSpace(c.FirstName) + " " + strings.TrimSpace(c.LastName))
	if full == "" {
		full = "Клиент"
	}
	uname := fmt.Sprintf("ID:%d", c.ID)
	if c.Username != "" {
		uname = "@" + c.Username
	}
	return full, uname
}

func buildSubscriptionInfo(devices []db.UserRecord) map[string]any {
	if len(devices) == 0 {
		return map[string]any{
			"status":       "unbound",
			"label":        "Не привязан",
			"paid_until":   "",
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": false,
		}
	}
	paid := devices[0].PaidUntil
	anyPunished := false
	for _, d := range devices {
		if d.SpeedLimit == "punish" {
			anyPunished = true
			break
		}
	}
	if paid == "" {
		return map[string]any{
			"status":       "unknown",
			"label":        "Срок не задан",
			"paid_until":   "",
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": anyPunished,
		}
	}
	exp, err := db.ParsePaidUntil(paid)
	if err != nil {
		return map[string]any{
			"status":       "unknown",
			"label":        "Ошибка даты",
			"paid_until":   paid,
			"days_left":    0,
			"progress_pct": 0,
			"any_punished": anyPunished,
		}
	}
	if exp.Year() >= 2099 {
		return map[string]any{
			"status":       "lifetime",
			"label":        "Бессрочно",
			"paid_until":   "∞",
			"days_left":    9999,
			"progress_pct": 100,
			"any_punished": anyPunished,
		}
	}
	daysLeft := pyFloorDays(time.Until(exp))
	var status, label string
	switch {
	case anyPunished:
		status, label = "punished", "Ограничен"
	case daysLeft > 3:
		status, label = "active", "Активна"
	case daysLeft >= 0:
		status, label = "expiring", "Скоро истекает"
	default:
		status, label = "expired", "Просрочена"
	}
	clamped := daysLeft
	if clamped < 0 {
		clamped = 0
	}
	pct := int((float64(clamped) / 30.0) * 100.0)
	if pct > 100 {
		pct = 100
	}
	return map[string]any{
		"status":       status,
		"label":        label,
		"paid_until":   exp.Format("02.01.2006"),
		"days_left":    daysLeft,
		"progress_pct": pct,
		"any_punished": anyPunished,
	}
}

func (s *Server) handleClientProfile(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	fullName, uname := clientDisplayName(cli)
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	if len(devices) == 0 {
		uSave := ""
		if strings.HasPrefix(uname, "@") {
			uSave = uname
		}
		_ = s.Store.AddPendingTGUser(cli.ID, fullName, uSave)
	}
	stats := s.VPN.GetVPNStats(false)
	byIP := make(map[string]vpn.PeerStat, len(stats))
	for _, st := range stats {
		byIP[st.IP] = st
	}

	items := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		st, hasStat := byIP[d.IPAddress]
		connState := "never"
		lastSeen := "Никогда"
		dl := "0 Б"
		ul := "0 Б"
		if hasStat {
			lastSeen = st.LastSeen
			dl = st.Downloaded
			ul = st.Uploaded
			switch st.OnlineEmoji {
			case "🟢":
				connState = "online"
			case "🟡":
				connState = "recent"
			case "🔴":
				connState = "offline"
			}
		}
		octs := strings.Split(d.IPAddress, ".")
		num := octs[len(octs)-1]
		name := d.ClientAlias
		if name == "" {
			name = "Конфигурация #" + num
		}
		loc := strings.TrimSpace(d.Protocol)
		if loc == "" && hasStat {
			loc = strings.TrimSpace(st.ServerAlias)
		}
		if loc == "" {
			loc = "🌐 VPN Node"
		}
		spd := d.SpeedLimit
		if spd == "" {
			spd = "max"
		}
		spdLbl := spd + " Мбит/с"
		if spd == "max" {
			spdLbl = "Без лимита"
		} else if spd == "punish" {
			spdLbl = "Ограничена"
		}
		items = append(items, map[string]any{
			"id":          d.IPAddress,
			"num":         num,
			"name":        name,
			"location":    loc,
			"conn_state":  connState,
			"last_seen":   lastSeen,
			"downloaded":  dl,
			"uploaded":    ul,
			"speed_label": spdLbl,
			"punished":    spd == "punish",
		})
	}

	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"version":      s.Cfg.Version,
		"project_name": s.Cfg.ProjectName,
		"user": map[string]any{
			"id":       cli.ID,
			"name":     fullName,
			"username": uname,
		},
		"subscription": buildSubscriptionInfo(devices),
		"devices":      items,
		"payment": map[string]any{
			"bank":    s.paymentBank(),
			"details": s.paymentDetails(),
			"amount":  s.paymentAmount(),
		},
	})
}

func (s *Server) handleClientRenameDevice(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	var body struct {
		IP    string `json:"ip"`
		Alias string `json:"alias"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Alias) == "" {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	cleanIP := strings.TrimSpace(body.IP)
	if !vpn.ValidateVPNIP(cleanIP, s.Cfg.VPNSubnet) {
		writeDetailError(w, 400, "Некорректный IP устройства")
		return
	}
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	owned := false
	for _, d := range devices {
		if d.IPAddress == cleanIP {
			owned = true
			break
		}
	}
	if !owned {
		writeDetailError(w, 403, "Устройство не принадлежит вашему аккаунту")
		return
	}
	cleanName := vpn.SanitizeAlias(body.Alias)
	_, _ = s.Store.UpdateUserField(cleanIP, "client_alias", cleanName)
	s.VPN.InvalidateStatsCache()
	det := "new_client_alias=" + cleanName + ",via=webapp"
	s.Store.LogAudit("CLIENT_RENAME", &cleanIP, &det, &cli.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "name": cleanName})
}

func (s *Server) handleClientUploadReceipt(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	devices, _ := s.Store.GetDevicesByTGID(cli.ID)
	if len(devices) == 0 {
		writeDetailError(w, 400, "Ваш профиль ещё не привязан администратором")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReceiptBytes+65536)
	if err := r.ParseMultipartForm(maxReceiptBytes + 65536); err != nil {
		writeDetailError(w, 400, "Файл слишком большой (максимум 10 МБ)")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeDetailError(w, 400, "Файл не найден")
		return
	}
	defer file.Close()

	ctype := strings.ToLower(strings.TrimSpace(hdr.Header.Get("Content-Type")))
	if ctype != "" && !allowedReceiptTypes[ctype] && !strings.HasPrefix(ctype, "image/") {
		writeDetailError(w, 400, "Загрузите фото, скриншот или PDF-файл чека")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxReceiptBytes+1))
	if err != nil || len(raw) == 0 {
		writeDetailError(w, 400, "Файл пустой")
		return
	}
	if len(raw) > maxReceiptBytes {
		writeDetailError(w, 400, "Файл слишком большой (максимум 10 МБ)")
		return
	}
	sigKind := detectReceiptSignature(raw)
	if sigKind == "" {
		writeDetailError(w, 400, "Недопустимый формат файла. Загрузите PNG, JPEG, WEBP, HEIC или PDF")
		return
	}

	fullName, uname := clientDisplayName(cli)
	sub := buildSubscriptionInfo(devices)
	expStr := fmt.Sprint(sub["paid_until"])
	if expStr == "" {
		expStr = "—"
	}
	caption := fmt.Sprintf(
		"🧾 <b>Новый чек на оплату</b> (Mini App)\n\n👤 %s (%s)\n🆔 TG ID: <code>%d</code>\n📱 Устройств: <b>%d</b>\n📅 Текущий срок: <code>%s</code>",
		html.EscapeString(fullName), html.EscapeString(uname), cli.ID, len(devices), html.EscapeString(expStr),
	)
	markup := tgapi.InlineKeyboardMarkup{
		InlineKeyboard: [][]tgapi.InlineKeyboardButton{
			{{Text: "✅ Подтвердить +1 месяц", CallbackData: fmt.Sprintf("pay_ok|%d|30", cli.ID)}},
			{{Text: "✅ Подтвердить +3 месяца", CallbackData: fmt.Sprintf("pay_ok|%d|90", cli.ID)}},
			{{Text: "❌ Отклонить", CallbackData: fmt.Sprintf("pay_no|%d", cli.ID)}},
		},
	}
	fname := hdr.Filename
	if fname == "" {
		if sigKind == "pdf" {
			fname = "receipt.pdf"
		} else {
			fname = "receipt.jpg"
		}
	}
	if s.Bot != nil {
		var serr error
		if sigKind == "pdf" {
			serr = s.Bot.SendDocumentBytes(s.Cfg.AdminID, fname, raw, caption, "HTML", markup)
		} else {
			serr = s.Bot.SendPhotoBytes(s.Cfg.AdminID, fname, raw, caption, "HTML", markup)
		}
		if serr != nil {
			writeDetailError(w, 500, "Не удалось отправить чек администратору")
			return
		}
	}
	det := fmt.Sprintf("tg_id=%d,devices=%d,via=webapp", cli.ID, len(devices))
	s.Store.LogAudit("CHECK_SENT", nil, &det, nil)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": "Чек отправлен администратору на проверку"})
}

func (s *Server) handleClientGetTickets(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	all, _ := s.Store.GetTickets("")
	result := []map[string]any{}
	for _, t := range all {
		if t.TGUserID != nil && *t.TGUserID == cli.ID {
			var msgs any
			if json.Unmarshal([]byte(t.Messages), &msgs) != nil {
				msgs = []map[string]any{{"sender": "user", "text": t.Messages, "time": t.CreatedAt}}
			}
			result = append(result, map[string]any{
				"id":         t.ID,
				"status":     t.Status,
				"created_at": t.CreatedAt,
				"messages":   msgs,
			})
			if len(result) >= 5 {
				break
			}
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "tickets": result})
}

func (s *Server) handleClientSendTicket(w http.ResponseWriter, r *http.Request, cli *ClientPrincipal) {
	var body struct {
		Text string `json:"text"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeDetailError(w, 400, "Введите текст сообщения")
		return
	}
	txt := strings.TrimSpace(body.Text)
	if txt == "" {
		writeDetailError(w, 400, "Введите текст сообщения")
		return
	}
	if len([]rune(txt)) > 2000 {
		writeDetailError(w, 400, "Сообщение слишком длинное (макс. 2000 символов)")
		return
	}
	fullName, uname := clientDisplayName(cli)
	aliasLbl := fullName
	if strings.HasPrefix(uname, "@") {
		aliasLbl = uname
	}
	openBefore := false
	if openList, err := s.Store.GetTickets("open"); err == nil {
		for _, t := range openList {
			if t.TGUserID != nil && *t.TGUserID == cli.ID {
				openBefore = true
				break
			}
		}
	}
	tid, err := s.Store.CreateTicket(cli.ID, aliasLbl, txt)
	if err != nil {
		writeDetailError(w, 500, "Ошибка создания тикета")
		return
	}
	if s.Bot != nil {
		markup := tgapi.InlineKeyboardMarkup{
			InlineKeyboard: [][]tgapi.InlineKeyboardButton{
				{{Text: "❌ Закрыть", CallbackData: fmt.Sprintf("admin_close_ticket|%d", cli.ID)}},
				{{Text: "💬 Ответить (Telegram)", CallbackData: fmt.Sprintf("admin_reply_ticket|%d", cli.ID)}},
			},
		}
		msg := fmt.Sprintf("🎟 <b>Тикет #%d | %s</b> (<code>%d</code>)\n\n💬 %s",
			tid, html.EscapeString(aliasLbl), cli.ID, html.EscapeString(txt))
		_, _ = s.Bot.SendMessage(s.Cfg.AdminID, msg, &tgapi.SendOptions{ParseMode: "HTML", ReplyMarkup: markup})
	}
	if !openBefore {
		det := fmt.Sprintf("tg_id=%d,via=webapp", cli.ID)
		s.Store.LogAudit("SUPPORT_TICKET_OPEN", nil, &det, nil)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "ticket_id": tid})
}

func (s *Server) handleClientCloseTicket(w http.ResponseWriter, _ *http.Request, cli *ClientPrincipal) {
	openList, _ := s.Store.GetTickets("open")
	closed := false
	for _, t := range openList {
		if t.TGUserID != nil && *t.TGUserID == cli.ID {
			_ = s.Store.CloseTicket(t.ID)
			closed = true
		}
	}
	if !closed {
		writeJSON(w, 200, map[string]any{"ok": true, "closed": false})
		return
	}
	if s.Bot != nil {
		_, _ = s.Bot.SendMessage(s.Cfg.AdminID, fmt.Sprintf("✅ <b>Тикет закрыт клиентом</b> (ID: <code>%d</code>, Mini App).", cli.ID), &tgapi.SendOptions{ParseMode: "HTML"})
	}
	det := fmt.Sprintf("tg_id=%d,closed_by=client,via=webapp", cli.ID)
	s.Store.LogAudit("SUPPORT_TICKET_CLOSE", nil, &det, nil)
	writeJSON(w, 200, map[string]any{"ok": true, "closed": true})
}
