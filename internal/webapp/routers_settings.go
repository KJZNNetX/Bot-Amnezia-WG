package webapp

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
)

func csvSafe(v string) string {
	txt := strings.ReplaceAll(v, "\r\n", " ")
	txt = strings.ReplaceAll(txt, "\n", " ")
	txt = strings.ReplaceAll(txt, "\r", " ")
	if txt != "" {
		switch txt[0] {
		case '=', '+', '-', '@', '\t', '\r':
			return "'" + txt
		}
	}
	return txt
}

func (s *Server) paymentBank() string {
	return s.Store.GetSetting("payment_bank", s.Cfg.DefaultPaymentBank)
}

func (s *Server) paymentDetails() string {
	return s.Store.GetSetting("payment_details", s.Cfg.DefaultPaymentDetails)
}

func (s *Server) paymentAmount() string {
	return s.Store.GetSetting("payment_amount", s.Cfg.DefaultPaymentAmount)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"anomaly_cpu_threshold": s.Store.GetSetting("anomaly_cpu_threshold", strconv.Itoa(s.Cfg.AnomalyCPUThreshold)),
		"anomaly_ram_threshold": s.Store.GetSetting("anomaly_ram_threshold", strconv.Itoa(s.Cfg.AnomalyRAMThreshold)),
		"billing_warn_days":     s.Store.GetSetting("billing_warn_days", strconv.Itoa(s.Cfg.BillingWarnDays)),
		"billing_critical_days": s.Store.GetSetting("billing_critical_days", strconv.Itoa(s.Cfg.BillingCriticalDays)),
		"payment_bank":          s.paymentBank(),
		"payment_details":       s.paymentDetails(),
		"payment_amount":        s.paymentAmount(),
	})
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var data map[string]any
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		writeDetailError(w, 400, "Некорректный JSON")
		return
	}
	if len(data) == 0 {
		writeDetailError(w, 400, "Пустые данные настроек")
		return
	}
	var unknown []string
	for k := range data {
		_, okInt := intSettingsRanges[k]
		_, okStr := strSettingsMaxLen[k]
		if !okInt && !okStr {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		if len(unknown) > 5 {
			unknown = unknown[:5]
		}
		writeDetailError(w, 400, "Недопустимые параметры настроек: "+strings.Join(unknown, ", "))
		return
	}

	validated := make(map[string]string, len(data))
	var keys []string
	for k, rawVal := range data {
		if rng, ok := intSettingsRanges[k]; ok {
			var numStr string
			switch v := rawVal.(type) {
			case float64:
				if v != math.Trunc(v) {
					writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
					return
				}
				numStr = strconv.FormatInt(int64(v), 10)
			case string:
				numStr = strings.TrimSpace(v)
			default:
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
				return
			}
			num, err := strconv.Atoi(numStr)
			if err != nil {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть целым числом", k))
				return
			}
			if num < rng[0] || num > rng[1] {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s должен быть в диапазоне %d..%d", k, rng[0], rng[1]))
				return
			}
			validated[k] = strconv.Itoa(num)
			keys = append(keys, k)
		} else if maxLen, ok := strSettingsMaxLen[k]; ok {
			txt := ""
			if rawVal != nil {
				txt = strings.TrimSpace(fmt.Sprint(rawVal))
			}
			if len([]rune(txt)) > maxLen {
				writeDetailError(w, 400, fmt.Sprintf("Параметр %s длиннее %d символов", k, maxLen))
				return
			}
			validated[k] = txt
			keys = append(keys, k)
		}
	}
	for k, v := range validated {
		_ = s.Store.SetSetting(k, v)
	}
	sort.Strings(keys)
	det := "keys=" + strings.Join(keys, ",")
	s.Store.LogAudit("SETTINGS_UPDATE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": "Настройки сохранены"})
}

func (s *Server) handleExportCSV(w http.ResponseWriter, _ *http.Request, adm *AdminPrincipal) {
	stats := s.VPN.GetVPNStats(false)
	users, _ := s.Store.GetAllUsers()

	var buf bytes.Buffer
	buf.WriteString("\ufeff")
	cw := csv.NewWriter(&buf)
	cw.Comma = ';'
	_ = cw.Write([]string{"IP", "Alias", "Server", "TG_ID", "Paid_Until", "Downloaded", "Uploaded"})

	seen := make(map[string]bool)
	for _, st := range stats {
		seen[st.IP] = true
		du := users[st.IP]
		tg := ""
		if du.TGUserID != nil {
			tg = strconv.FormatInt(*du.TGUserID, 10)
		}
		_ = cw.Write([]string{
			csvSafe(st.IP),
			csvSafe(du.Alias),
			csvSafe(st.ServerAlias),
			csvSafe(tg),
			csvSafe(du.PaidUntil),
			csvSafe(st.Downloaded),
			csvSafe(st.Uploaded),
		})
	}
	for ip, du := range users {
		if seen[ip] {
			continue
		}
		tg := ""
		if du.TGUserID != nil {
			tg = strconv.FormatInt(*du.TGUserID, 10)
		}
		_ = cw.Write([]string{
			csvSafe(ip),
			csvSafe(du.Alias),
			csvSafe(du.Protocol),
			csvSafe(tg),
			csvSafe(du.PaidUntil),
			"0 Б",
			"0 Б",
		})
	}
	cw.Flush()
	det := fmt.Sprintf("rows=%d", len(seen))
	s.Store.LogAudit("EXPORT_CSV", nil, &det, &adm.ID)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=users.csv")
	w.WriteHeader(200)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleExportBackup(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	det := "database.db downloaded"
	s.Store.LogAudit("BACKUP", nil, &det, &adm.ID)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=database_%d.db", time.Now().Unix()))
	http.ServeFile(w, r, s.Cfg.DBFile)
}

var auditIcons = map[string]string{
	"SET_SPEED": "⚡", "EXTEND": "📅", "DELETE_PEER": "🗑",
	"BIND": "🔗", "UNBIND": "🔓", "RENAME": "✏️",
	"CREATE_USER": "➕", "REGENERATE_CONFIG": "🔄", "REGISTER": "📝",
	"SYNC_PEERS": "🔄", "BULK_ACTION": "📦", "BULK_MSG": "✉️",
	"TICKET_REPLY": "💬", "TICKET_CLOSE": "✅", "TICKET_DELETE": "🗑",
	"CLIENT_RENAME": "📱", "CHECK_SENT": "🧾",
	"SUPPORT_TICKET_OPEN": "🎟", "SUPPORT_TICKET_CLOSE": "✅",
	"BROADCAST": "📢", "BACKUP": "💾", "EXPORT_CSV": "📊",
	"SETTINGS_UPDATE": "⚙️", "WEBHOOK_SETUP": "🌐",
	"AUTH_LOGIN": "🔐", "AUTH_LOGOUT": "🚪", "AUTH_RATE_LIMIT": "🛡️",
	"BOT_START": "🚀", "BOT_SHUTDOWN": "🛑", "AUTO_PUNISH": "🚨",
}

var auditNames = map[string]string{
	"SET_SPEED": "Скорость", "EXTEND": "Продление",
	"DELETE_PEER": "Удаление", "BIND": "Привязка TG",
	"UNBIND": "Отвязка TG", "RENAME": "Переим.",
	"CREATE_USER": "Создание", "REGENERATE_CONFIG": "Перевыпуск",
	"REGISTER": "Регистрация", "SYNC_PEERS": "Синхр.",
	"BULK_ACTION": "Массовое", "BULK_MSG": "Рассылка группе",
	"TICKET_REPLY": "Ответ тикету", "TICKET_CLOSE": "Закр. тикета",
	"TICKET_DELETE": "Удал. тикета",
	"CLIENT_RENAME": "Переим. клиентом", "CHECK_SENT": "Чек оплаты",
	"SUPPORT_TICKET_OPEN": "Новый тикет", "SUPPORT_TICKET_CLOSE": "Закр. тикета",
	"BROADCAST": "Рассылка", "BACKUP": "Бэкап", "EXPORT_CSV": "Экспорт CSV",
	"SETTINGS_UPDATE": "Настройки", "WEBHOOK_SETUP": "Webhook",
	"AUTH_LOGIN": "Вход в CRM", "AUTH_LOGOUT": "Выход", "AUTH_RATE_LIMIT": "Блок входа",
	"BOT_START": "Запуск", "BOT_SHUTDOWN": "Стоп", "AUTO_PUNISH": "Авто-карцер",
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request) {
	flt := strings.TrimSpace(r.URL.Query().Get("flt"))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 80
	}
	if limit > 200 {
		limit = 200
	}
	rows, _ := s.Store.GetAuditLog(limit)
	result := []map[string]any{}
	for _, row := range rows {
		if flt != "" && flt != "all" {
			if flt == "AUTH" {
				if !strings.HasPrefix(row.Action, "AUTH_") {
					continue
				}
			} else if row.Action != flt {
				continue
			}
		}
		name := auditNames[row.Action]
		if name == "" {
			name = row.Action
		}
		icon := auditIcons[row.Action]
		if icon == "" {
			icon = "🔹"
		}
		admStr := ""
		var admVal any
		if row.AdminID != nil {
			admVal = *row.AdminID
			admStr = strconv.FormatInt(*row.AdminID, 10)
		}
		if q != "" {
			hay := strings.ToLower(fmt.Sprintf("%s %s %s %s %s", row.Action, name, row.TargetIP, row.Details, admStr))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		ts := row.Timestamp
		if len(ts) > 16 {
			ts = ts[:16]
		}
		result = append(result, map[string]any{
			"ts":       ts,
			"action":   row.Action,
			"icon":     icon,
			"name":     name,
			"ip":       row.TargetIP,
			"details":  row.Details,
			"admin_id": admVal,
		})
		if len(result) >= 60 {
			break
		}
	}
	writeJSON(w, 200, result)
}

// --- Tickets & Broadcast ---

func (s *Server) handleGetTickets(w http.ResponseWriter, r *http.Request) {
	st := r.URL.Query().Get("status")
	if st != "" && st != "open" && st != "closed" {
		writeDetailError(w, 400, "Invalid ticket status")
		return
	}
	list, _ := s.Store.GetTickets(st)
	writeJSON(w, 200, list)
}

func (s *Server) dispatchTicketRoute(w http.ResponseWriter, r *http.Request, path string, adm *AdminPrincipal) {
	parts := strings.Split(strings.TrimPrefix(path, "/api/ticket/"), "/")
	if len(parts) != 2 || r.Method != http.MethodPost {
		writeDetailError(w, 404, "Not Found")
		return
	}
	tid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		writeDetailError(w, 400, "Invalid ticket id")
		return
	}
	ticket, _ := s.Store.GetTicket(tid)
	if ticket == nil {
		writeDetailError(w, 404, "Ticket not found")
		return
	}

	switch parts[1] {
	case "reply":
		var body struct {
			Text string `json:"text"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Text) == "" || len(body.Text) > 4000 {
			writeDetailError(w, 400, "Empty reply text")
			return
		}
		txt := strings.TrimSpace(body.Text)
		delivered := false
		if ticket.TGUserID != nil && s.Bot != nil {
			safeText := html.EscapeString(txt)
			if _, serr := s.Bot.SendMessage(*ticket.TGUserID, "📩 <b>Ответ службы поддержки:</b>\n\n"+safeText, &tgapi.SendOptions{ParseMode: "HTML"}); serr == nil {
				delivered = true
			}
		}
		_ = s.Store.ReplyTicket(tid, txt)
		det := fmt.Sprintf("ticket_id=%d,delivered=%v", tid, delivered)
		s.Store.LogAudit("TICKET_REPLY", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true, "delivered": delivered})
	case "close":
		if ticket.TGUserID != nil && s.Bot != nil {
			_, _ = s.Bot.SendMessage(*ticket.TGUserID, "🎟️ Ваш тикет был закрыт администратором. Спасибо за обращение!", &tgapi.SendOptions{ParseMode: "HTML"})
		}
		_ = s.Store.CloseTicket(tid)
		det := fmt.Sprintf("ticket_id=%d", tid)
		s.Store.LogAudit("TICKET_CLOSE", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true})
	case "delete":
		_ = s.Store.DeleteTicket(tid)
		det := fmt.Sprintf("ticket_id=%d", tid)
		s.Store.LogAudit("TICKET_DELETE", nil, &det, &adm.ID)
		writeJSON(w, 200, map[string]any{"ok": true})
	default:
		writeDetailError(w, 404, "Not Found")
	}
}

func (s *Server) handleBroadcast(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Text string `json:"text"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || strings.TrimSpace(body.Text) == "" || len(body.Text) > 4000 {
		writeDetailError(w, 400, "Текст рассылки не может быть пустым")
		return
	}
	txt := strings.TrimSpace(body.Text)
	users, _ := s.Store.GetAllUsers()
	tgSet := make(map[int64]bool)
	for _, u := range users {
		if u.TGUserID != nil {
			tgSet[*u.TGUserID] = true
		}
	}
	var recipients []int64
	for id := range tgSet {
		recipients = append(recipients, id)
	}
	if s.Bot != nil {
		go func() {
			for _, id := range recipients {
				_, _ = s.Bot.SendMessage(id, txt, nil)
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	det := fmt.Sprintf("recipients=%d", len(recipients))
	s.Store.LogAudit("BROADCAST", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true, "msg": fmt.Sprintf("Рассылка запущена для %d пользователей", len(recipients))})
}
