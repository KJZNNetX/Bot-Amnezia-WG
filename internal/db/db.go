// Package db implements the pure-Go SQLite repository (modernc.org/sqlite) with WAL mode.
package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var allowedUserFields = map[string]bool{
	"alias":            true,
	"speed_limit":      true,
	"tg_user_id":       true,
	"paid_until":       true,
	"protocol":         true,
	"client_alias":     true,
	"prev_speed_limit": true,
}

// UserRecord represents a row in the users table.
type UserRecord struct {
	IPAddress      string
	Alias          string
	Protocol       string
	SpeedLimit     string
	TGUserID       *int64
	PaidUntil      string
	ClientAlias    string
	ConfigText     string
	PrevSpeedLimit string
}

// ServerStat represents a historical server telemetry point.
type ServerStat struct {
	Timestamp int64   `json:"timestamp"`
	CPU       float64 `json:"cpu"`
	RAM       float64 `json:"ram"`
	RXSpeed   float64 `json:"rx_speed"`
	TXSpeed   float64 `json:"tx_speed"`
}

// AuditRow represents a row in audit_log.
type AuditRow struct {
	Timestamp string
	Action    string
	TargetIP  string
	Details   string
	AdminID   *int64
}

// PendingTGUser represents a waiting-room Telegram user.
type PendingTGUser struct {
	TGUserID  int64  `json:"tg_user_id"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
	CreatedAt string `json:"created_at"`
}

// TicketRow represents a support ticket joined with optional user IP.
type TicketRow struct {
	ID        int64   `json:"id"`
	TGUserID  *int64  `json:"tg_user_id"`
	Alias     string  `json:"alias"`
	Messages  string  `json:"messages"`
	Status    string  `json:"status"`
	CreatedAt string  `json:"created_at"`
	IP        *string `json:"ip"`
}

// BillingAccount groups subscription state per tg_user_id.
type BillingAccount struct {
	TGUserID  int64
	PaidUntil string
}

// Store wraps the SQLite connection pool.
type Store struct {
	db   *sql.DB
	path string
}

// Open opens and initializes the SQLite database at path with WAL and busy_timeout=15000.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(15000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", filepath.ToSlash(path))
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(4)

	s := &Store{db: sqlDB, path: path}
	if err := s.InitSchema(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	if err := s.InitPanelV3Schema(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	if err := s.InitXrayV3Schema(); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Path() string {
	return s.path
}

// InitSchema creates all tables and runs idempotent column migrations matching db/schema.py.
func (s *Store) InitSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			ip_address   TEXT PRIMARY KEY,
			alias        TEXT    DEFAULT 'Новый пользователь',
			protocol     TEXT,
			speed_limit  TEXT    DEFAULT 'max',
			tg_user_id   INTEGER DEFAULT NULL,
			paid_until   TEXT    DEFAULT NULL,
			client_alias TEXT    DEFAULT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_log (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp  TEXT    NOT NULL,
			action     TEXT    NOT NULL,
			target_ip  TEXT,
			details    TEXT,
			admin_id   INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER PRIMARY KEY
		)`,
		`INSERT OR IGNORE INTO schema_version (version) VALUES (4)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key   TEXT PRIMARY KEY,
			value TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS server_stats (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp    INTEGER NOT NULL,
			server_name  TEXT NOT NULL,
			cpu          REAL,
			ram          REAL,
			rx_speed     REAL,
			tx_speed     REAL
		)`,
		`CREATE TABLE IF NOT EXISTS tickets (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			tg_user_id INTEGER,
			alias      TEXT,
			messages   TEXT,
			status     TEXT DEFAULT 'open',
			created_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS pending_tg_users (
			tg_user_id INTEGER PRIMARY KEY,
			first_name TEXT,
			username   TEXT,
			created_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS billing_notified (
			tg_user_id  INTEGER NOT NULL,
			notice_type TEXT    NOT NULL,
			date        TEXT    NOT NULL,
			PRIMARY KEY (tg_user_id, notice_type, date)
		)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return err
		}
	}

	migrations := []string{
		`ALTER TABLE users ADD COLUMN tg_user_id INTEGER DEFAULT NULL`,
		`ALTER TABLE users ADD COLUMN paid_until TEXT DEFAULT NULL`,
		`ALTER TABLE users ADD COLUMN client_alias TEXT DEFAULT NULL`,
		`ALTER TABLE users ADD COLUMN config_text TEXT DEFAULT NULL`,
		`ALTER TABLE users ADD COLUMN prev_speed_limit TEXT DEFAULT NULL`,
	}
	for _, m := range migrations {
		_, _ = s.db.Exec(m) // duplicate column name is expected on existing DBs
	}

	cutoff := time.Now().Unix() - 48*3600
	_, _ = s.db.Exec(`DELETE FROM server_stats WHERE timestamp < ?`, cutoff)
	return nil
}

func scanUser(sc interface{ Scan(dest ...any) error }) (*UserRecord, error) {
	var u UserRecord
	var alias, proto, speed, paid, calias, conf, prev sql.NullString
	var tgID sql.NullInt64
	err := sc.Scan(&u.IPAddress, &alias, &proto, &speed, &tgID, &paid, &calias, &conf, &prev)
	if err != nil {
		return nil, err
	}
	u.Alias = alias.String
	u.Protocol = proto.String
	u.SpeedLimit = speed.String
	if u.SpeedLimit == "" {
		u.SpeedLimit = "max"
	}
	if tgID.Valid {
		v := tgID.Int64
		u.TGUserID = &v
	}
	u.PaidUntil = paid.String
	u.ClientAlias = calias.String
	u.ConfigText = conf.String
	u.PrevSpeedLimit = prev.String
	return &u, nil
}

const userColumns = `ip_address, alias, protocol, speed_limit, tg_user_id, paid_until, client_alias, config_text, prev_speed_limit`

func (s *Store) GetAllUsers() (map[string]UserRecord, error) {
	rows, err := s.db.Query(`SELECT ` + userColumns + ` FROM users`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]UserRecord)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out[u.IPAddress] = *u
	}
	return out, rows.Err()
}

func (s *Store) GetUserByIP(ip string) (*UserRecord, error) {
	row := s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE ip_address = ?`, ip)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) GetUserByTGID(tgID int64) (*UserRecord, error) {
	row := s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE tg_user_id = ?`, tgID)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

func (s *Store) GetDevicesByTGID(tgID int64) ([]UserRecord, error) {
	rows, err := s.db.Query(`SELECT `+userColumns+` FROM users WHERE tg_user_id = ?`, tgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []UserRecord
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *u)
	}
	return list, rows.Err()
}

func (s *Store) UpdateUserField(ip, field string, value any) (bool, error) {
	if !allowedUserFields[field] {
		return false, fmt.Errorf("disallowed field: %s", field)
	}
	q := fmt.Sprintf(`INSERT INTO users (ip_address, %s) VALUES (?, ?) ON CONFLICT(ip_address) DO UPDATE SET %s = excluded.%s`, field, field, field)
	_, err := s.db.Exec(q, ip, value)
	return err == nil, err
}

func (s *Store) InsertNewPeerUser(ip, alias, protocol string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO users (ip_address, alias, protocol, speed_limit) VALUES (?, ?, ?, 'max')`, ip, alias, protocol)
	return err
}

func (s *Store) UpsertUsersBatch(pairs [][2]string) error {
	if len(pairs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO users (ip_address, protocol) VALUES (?, ?) ON CONFLICT(ip_address) DO UPDATE SET protocol = excluded.protocol WHERE users.protocol IS NULL OR users.protocol = ''`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, p := range pairs {
		if _, err := stmt.Exec(p[0], p[1]); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteUser(ip string) error {
	_, err := s.db.Exec(`DELETE FROM users WHERE ip_address = ?`, ip)
	return err
}

func (s *Store) BindTGToIP(ip string, tgID int64) error {
	_, err := s.UpdateUserField(ip, "tg_user_id", tgID)
	return err
}

// ParsePaidUntil parses ISO timestamps stored by Python ("2026-12-31T23:59:59" or "2026-12-31 23:59:59" or "2026-12-31").
func ParsePaidUntil(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		time.RFC3339,
		"2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized date %q", raw)
}

func (s *Store) ExtendPaidUntil(ip string, days int) (string, error) {
	u, err := s.GetUserByIP(ip)
	if err != nil {
		return "", err
	}
	now := time.Now()
	base := now
	if u != nil && u.PaidUntil != "" {
		if parsed, perr := ParsePaidUntil(u.PaidUntil); perr == nil {
			if parsed.Year() < 2099 && parsed.After(now) {
				base = parsed
			}
		}
	}
	newDate := base.AddDate(0, 0, days)
	iso := newDate.Format("2006-01-02T15:04:05")
	if _, err := s.UpdateUserField(ip, "paid_until", iso); err != nil {
		return "", err
	}
	if u != nil && u.TGUserID != nil {
		_ = s.ClearBillingNotified(*u.TGUserID)
	}
	return iso, nil
}

func (s *Store) ExtendPaidUntilForTG(tgID int64, days int) (string, error) {
	devs, err := s.GetDevicesByTGID(tgID)
	if err != nil {
		return "", err
	}
	if len(devs) == 0 {
		return "", fmt.Errorf("нет устройств для tg_user_id=%d", tgID)
	}
	now := time.Now()
	bestBase := now
	for _, d := range devs {
		if d.PaidUntil != "" {
			if dt, perr := ParsePaidUntil(d.PaidUntil); perr == nil && dt.After(bestBase) {
				bestBase = dt
			}
		}
	}
	if bestBase.Year() >= 2099 {
		bestBase = now
	}
	newDate := bestBase.AddDate(0, 0, days)
	iso := newDate.Format("2006-01-02T15:04:05")
	if _, err := s.db.Exec(`UPDATE users SET paid_until = ? WHERE tg_user_id = ?`, iso, tgID); err != nil {
		return "", err
	}
	_ = s.ClearBillingNotified(tgID)
	return iso, nil
}

func (s *Store) GetBillingAccounts() ([]BillingAccount, error) {
	rows, err := s.db.Query(`SELECT tg_user_id, MIN(paid_until) FROM users WHERE tg_user_id IS NOT NULL AND paid_until IS NOT NULL AND paid_until != '' GROUP BY tg_user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BillingAccount
	for rows.Next() {
		var a BillingAccount
		if err := rows.Scan(&a.TGUserID, &a.PaidUntil); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SaveUserConfig(ip, confText string) error {
	_, err := s.db.Exec(`UPDATE users SET config_text = ? WHERE ip_address = ?`, confText, ip)
	return err
}

func (s *Store) GetUserConfig(ip string) string {
	var c sql.NullString
	_ = s.db.QueryRow(`SELECT config_text FROM users WHERE ip_address = ?`, ip).Scan(&c)
	return c.String
}

// --- Settings ---

func (s *Store) GetSetting(key, def string) string {
	var v sql.NullString
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if err != nil || !v.Valid {
		return def
	}
	return v.String
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

// --- Server Stats ---

func (s *Store) LogServerStat(serverName string, cpu, ram, rxSpeed, txSpeed float64) error {
	_, err := s.db.Exec(`INSERT INTO server_stats (timestamp, server_name, cpu, ram, rx_speed, tx_speed) VALUES (?, ?, ?, ?, ?, ?)`,
		time.Now().Unix(), serverName, cpu, ram, rxSpeed, txSpeed)
	return err
}

func (s *Store) GetServerHistory(serverName string, hours int) ([]ServerStat, error) {
	cutoff := time.Now().Unix() - int64(hours)*3600
	rows, err := s.db.Query(`SELECT timestamp, cpu, ram, rx_speed, tx_speed FROM server_stats WHERE server_name = ? AND timestamp >= ? ORDER BY timestamp ASC`, serverName, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ServerStat{}
	for rows.Next() {
		var st ServerStat
		if err := rows.Scan(&st.Timestamp, &st.CPU, &st.RAM, &st.RXSpeed, &st.TXSpeed); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// --- Audit Log ---

func (s *Store) LogAudit(action string, targetIP, details *string, adminID *int64) {
	ts := time.Now().Format("2006-01-02 15:04:05")
	_, _ = s.db.Exec(`INSERT INTO audit_log (timestamp, action, target_ip, details, admin_id) VALUES (?, ?, ?, ?, ?)`,
		ts, action, targetIP, details, adminID)
}

func (s *Store) GetAuditLog(limit int) ([]AuditRow, error) {
	rows, err := s.db.Query(`SELECT timestamp, action, target_ip, details, admin_id FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		var tip, det sql.NullString
		var aid sql.NullInt64
		if err := rows.Scan(&r.Timestamp, &r.Action, &tip, &det, &aid); err != nil {
			return nil, err
		}
		r.TargetIP = tip.String
		r.Details = det.String
		if aid.Valid {
			v := aid.Int64
			r.AdminID = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- Billing Notifications ---

func (s *Store) WasNotifiedToday(tgID int64, noticeType string) bool {
	today := time.Now().Format("2006-01-02")
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM billing_notified WHERE tg_user_id=? AND notice_type=? AND date=?`, tgID, noticeType, today).Scan(&one)
	return err == nil
}

func (s *Store) MarkNotified(tgID int64, noticeType string) error {
	today := time.Now().Format("2006-01-02")
	_, err := s.db.Exec(`INSERT OR IGNORE INTO billing_notified (tg_user_id, notice_type, date) VALUES (?, ?, ?)`, tgID, noticeType, today)
	return err
}

func (s *Store) ClearBillingNotified(tgID int64) error {
	_, err := s.db.Exec(`DELETE FROM billing_notified WHERE tg_user_id=?`, tgID)
	return err
}

// --- Waiting Room ---

func (s *Store) AddPendingTGUser(tgID int64, firstName, username string) error {
	now := time.Now().Format("2006-01-02T15:04:05")
	_, err := s.db.Exec(`
		INSERT INTO pending_tg_users (tg_user_id, first_name, username, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(tg_user_id) DO UPDATE SET
			first_name = excluded.first_name,
			username = excluded.username,
			created_at = excluded.created_at`, tgID, firstName, username, now)
	return err
}

func (s *Store) GetPendingTGUsers() ([]PendingTGUser, error) {
	rows, err := s.db.Query(`SELECT tg_user_id, first_name, username, created_at FROM pending_tg_users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PendingTGUser{}
	for rows.Next() {
		var p PendingTGUser
		var fn, un, ca sql.NullString
		if err := rows.Scan(&p.TGUserID, &fn, &un, &ca); err != nil {
			return nil, err
		}
		p.FirstName = fn.String
		p.Username = un.String
		p.CreatedAt = ca.String
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) RemovePendingTGUser(tgID int64) error {
	_, err := s.db.Exec(`DELETE FROM pending_tg_users WHERE tg_user_id = ?`, tgID)
	return err
}

// --- Tickets ---

type TicketMessage struct {
	Sender string `json:"sender"`
	Text   string `json:"text"`
	Time   string `json:"time,omitempty"`
}

func (s *Store) CreateTicket(tgID int64, alias, text string) (int64, error) {
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	msgObj := TicketMessage{Sender: "user", Text: text, Time: nowStr}

	var existingID int64
	var existingMsgs sql.NullString
	err := s.db.QueryRow(`SELECT id, messages FROM tickets WHERE tg_user_id = ? AND status = 'open' ORDER BY id DESC LIMIT 1`, tgID).Scan(&existingID, &existingMsgs)
	if err == nil {
		var msgs []TicketMessage
		if uerr := json.Unmarshal([]byte(existingMsgs.String), &msgs); uerr != nil {
			msgs = []TicketMessage{{Sender: "user", Text: existingMsgs.String}}
		}
		msgs = append(msgs, msgObj)
		raw, _ := json.Marshal(msgs)
		if _, err := s.db.Exec(`UPDATE tickets SET messages = ?, status = 'open' WHERE id = ?`, string(raw), existingID); err != nil {
			return 0, err
		}
		return existingID, nil
	}

	raw, _ := json.Marshal([]TicketMessage{msgObj})
	res, err := s.db.Exec(`INSERT INTO tickets (tg_user_id, alias, messages, status, created_at) VALUES (?, ?, ?, 'open', ?)`,
		tgID, alias, string(raw), nowStr)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetTickets(status string) ([]TicketRow, error) {
	q := `SELECT t.id, t.tg_user_id, t.alias, t.messages, t.status, t.created_at, MIN(u.ip_address) as ip
	      FROM tickets t LEFT JOIN users u ON t.tg_user_id = u.tg_user_id`
	var args []any
	if status != "" {
		q += ` WHERE t.status = ?`
		args = append(args, status)
	}
	q += ` GROUP BY t.id ORDER BY t.id DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TicketRow{}
	for rows.Next() {
		var tr TicketRow
		var uid sql.NullInt64
		var al, ms, st, ca, ip sql.NullString
		if err := rows.Scan(&tr.ID, &uid, &al, &ms, &st, &ca, &ip); err != nil {
			return nil, err
		}
		if uid.Valid {
			v := uid.Int64
			tr.TGUserID = &v
		}
		tr.Alias = al.String
		tr.Messages = ms.String
		tr.Status = st.String
		tr.CreatedAt = ca.String
		if ip.Valid {
			v := ip.String
			tr.IP = &v
		}
		out = append(out, tr)
	}
	return out, rows.Err()
}

func (s *Store) GetTicket(id int64) (*TicketRow, error) {
	var tr TicketRow
	var uid sql.NullInt64
	var al, ms, st, ca, ip sql.NullString
	err := s.db.QueryRow(`SELECT t.id, t.tg_user_id, t.alias, t.messages, t.status, t.created_at, u.ip_address as ip
		FROM tickets t LEFT JOIN users u ON t.tg_user_id = u.tg_user_id WHERE t.id = ? LIMIT 1`, id).
		Scan(&tr.ID, &uid, &al, &ms, &st, &ca, &ip)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if uid.Valid {
		v := uid.Int64
		tr.TGUserID = &v
	}
	tr.Alias = al.String
	tr.Messages = ms.String
	tr.Status = st.String
	tr.CreatedAt = ca.String
	if ip.Valid {
		v := ip.String
		tr.IP = &v
	}
	return &tr, nil
}

func (s *Store) ReplyTicket(id int64, replyText string) error {
	var rawMsgs sql.NullString
	err := s.db.QueryRow(`SELECT messages FROM tickets WHERE id = ?`, id).Scan(&rawMsgs)
	if err != nil {
		return err
	}
	var msgs []TicketMessage
	if uerr := json.Unmarshal([]byte(rawMsgs.String), &msgs); uerr != nil {
		msgs = []TicketMessage{{Sender: "user", Text: rawMsgs.String}}
	}
	msgs = append(msgs, TicketMessage{
		Sender: "admin",
		Text:   replyText,
		Time:   time.Now().Format("2006-01-02 15:04:05"),
	})
	encoded, _ := json.Marshal(msgs)
	_, err = s.db.Exec(`UPDATE tickets SET messages = ? WHERE id = ?`, string(encoded), id)
	return err
}

func (s *Store) CloseTicket(id int64) error {
	_, err := s.db.Exec(`UPDATE tickets SET status = 'closed' WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteTicket(id int64) error {
	_, err := s.db.Exec(`DELETE FROM tickets WHERE id = ?`, id)
	return err
}
