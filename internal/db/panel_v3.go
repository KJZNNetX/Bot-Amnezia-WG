package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
)

// AdminAccount represents a standalone web panel administrator account.
type AdminAccount struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	TOTPSecret   string `json:"-"`
	TOTPEnabled  bool   `json:"totp_enabled"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// AdminSession tracks an active browser login session for revocation and auditing.
type AdminSession struct {
	ID        string `json:"id"`
	AdminID   int64  `json:"admin_id"`
	Username  string `json:"username"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	LastSeen  int64  `json:"last_seen"`
}

// ManagedNode is a SQLite-persisted VPN server node managed directly from the web UI.
type ManagedNode struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Container     string `json:"container"`
	Iface         string `json:"iface"`
	Alias         string `json:"alias"`
	Host          string `json:"host"`
	Port          string `json:"port"`
	User          string `json:"user"`
	AgentURL      string `json:"agent_url"`
	WGCmd         string `json:"wg_cmd"`
	XrayContainer string `json:"xray_container"`
	Enabled       bool   `json:"enabled"`
	SortOrder     int    `json:"sort_order"`
	CreatedAt     string `json:"created_at"`
}

// ToNodeSpec converts a DB-stored ManagedNode into runtime config.NodeSpec.
func (m ManagedNode) ToNodeSpec() config.NodeSpec {
	var portVal any
	if m.Host != "local" && m.Port != "" {
		portVal = m.Port
	}
	return config.NodeSpec{
		ID:        m.ID,
		Name:      m.Name,
		Container: m.Container,
		Iface:     m.Iface,
		Alias:     m.Alias,
		Host:      m.Host,
		Port:      portVal,
		User:      m.User,
		AgentURL:  m.AgentURL,
		WGCmd:     m.WGCmd,
	}
}

// VLESSClient represents a managed Xray VLESS Reality client linked to a node & optional subscriber.
type VLESSClient struct {
	UUID      string `json:"uuid"`
	Email     string `json:"email"`
	NodeID    string `json:"node_id"`
	InboundID int    `json:"inbound_id"`
	TGUserID  *int64 `json:"tg_user_id"`
	Alias     string `json:"alias"`
	PaidUntil string `json:"paid_until"`
	Enabled   bool   `json:"enabled"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
	VLESSURI  string `json:"vless_uri"`
	CreatedAt string `json:"created_at"`
}

// InitPanelV3Schema creates tables for v3.0 standalone auth, sessions, dynamic nodes, and VLESS clients.
func (s *Store) InitPanelV3Schema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS admin_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			totp_secret TEXT DEFAULT '',
			totp_enabled INTEGER DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (
			id TEXT PRIMARY KEY,
			admin_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			ip TEXT DEFAULT '',
			user_agent TEXT DEFAULT '',
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			last_seen INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			container TEXT NOT NULL,
			iface TEXT DEFAULT 'awg0',
			alias TEXT NOT NULL,
			host TEXT NOT NULL,
			port TEXT DEFAULT '22',
			ssh_user TEXT DEFAULT 'root',
			agent_url TEXT DEFAULT '',
			wg_cmd TEXT DEFAULT 'awg',
			xray_container TEXT DEFAULT '',
			enabled INTEGER DEFAULT 1,
			sort_order INTEGER DEFAULT 0,
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS vless_clients (
			uuid TEXT PRIMARY KEY,
			email TEXT NOT NULL,
			node_id TEXT NOT NULL,
			inbound_id INTEGER DEFAULT 0,
			tg_user_id INTEGER,
			alias TEXT DEFAULT '',
			paid_until TEXT DEFAULT '',
			enabled INTEGER DEFAULT 1,
			up_bytes INTEGER DEFAULT 0,
			down_bytes INTEGER DEFAULT 0,
			vless_uri TEXT DEFAULT '',
			created_at TEXT NOT NULL
		)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("init panel v3 schema: %w", err)
		}
	}
	return nil
}

// --- Admin Accounts ---

func (s *Store) CountAdminAccounts() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM admin_accounts`).Scan(&n)
	return n
}

func (s *Store) GetAdminAccountByUsername(username string) (*AdminAccount, error) {
	var a AdminAccount
	var totpEn int
	err := s.db.QueryRow(`SELECT id, username, password_hash, totp_secret, totp_enabled, created_at, updated_at FROM admin_accounts WHERE LOWER(username) = LOWER(?) LIMIT 1`, strings.TrimSpace(username)).
		Scan(&a.ID, &a.Username, &a.PasswordHash, &a.TOTPSecret, &totpEn, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.TOTPEnabled = totpEn != 0
	return &a, nil
}

func (s *Store) GetFirstAdminAccount() (*AdminAccount, error) {
	var a AdminAccount
	var totpEn int
	err := s.db.QueryRow(`SELECT id, username, password_hash, totp_secret, totp_enabled, created_at, updated_at FROM admin_accounts ORDER BY id ASC LIMIT 1`).
		Scan(&a.ID, &a.Username, &a.PasswordHash, &a.TOTPSecret, &totpEn, &a.CreatedAt, &a.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a.TOTPEnabled = totpEn != 0
	return &a, nil
}

func (s *Store) UpsertAdminAccount(username, passwordHash string) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	username = strings.TrimSpace(username)
	_, err := s.db.Exec(`
		INSERT INTO admin_accounts (username, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`,
		username, passwordHash, now, now)
	return err
}

func (s *Store) UpdateAdminTOTP(username, secret string, enabled bool) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	en := 0
	if enabled {
		en = 1
	}
	_, err := s.db.Exec(`UPDATE admin_accounts SET totp_secret = ?, totp_enabled = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)`,
		secret, en, now, strings.TrimSpace(username))
	return err
}

// --- Admin Sessions ---

func (s *Store) CreateAdminSession(sess AdminSession) error {
	_, _ = s.db.Exec(`DELETE FROM admin_sessions WHERE expires_at < ?`, time.Now().Unix())
	_, err := s.db.Exec(`INSERT INTO admin_sessions (id, admin_id, username, ip, user_agent, created_at, expires_at, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.AdminID, sess.Username, sess.IP, sess.UserAgent, sess.CreatedAt, sess.ExpiresAt, sess.LastSeen)
	return err
}

func (s *Store) GetAdminSession(id string) (*AdminSession, error) {
	var sess AdminSession
	err := s.db.QueryRow(`SELECT id, admin_id, username, ip, user_agent, created_at, expires_at, last_seen FROM admin_sessions WHERE id = ? LIMIT 1`, id).
		Scan(&sess.ID, &sess.AdminID, &sess.Username, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeen)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if time.Now().Unix() > sess.ExpiresAt {
		_, _ = s.db.Exec(`DELETE FROM admin_sessions WHERE id = ?`, id)
		return nil, nil
	}
	return &sess, nil
}

func (s *Store) TouchAdminSession(id string) {
	_, _ = s.db.Exec(`UPDATE admin_sessions SET last_seen = ? WHERE id = ?`, time.Now().Unix(), id)
}

func (s *Store) ListAdminSessions() ([]AdminSession, error) {
	now := time.Now().Unix()
	_, _ = s.db.Exec(`DELETE FROM admin_sessions WHERE expires_at < ?`, now)
	rows, err := s.db.Query(`SELECT id, admin_id, username, ip, user_agent, created_at, expires_at, last_seen FROM admin_sessions ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AdminSession{}
	for rows.Next() {
		var sess AdminSession
		if rows.Scan(&sess.ID, &sess.AdminID, &sess.Username, &sess.IP, &sess.UserAgent, &sess.CreatedAt, &sess.ExpiresAt, &sess.LastSeen) == nil {
			out = append(out, sess)
		}
	}
	return out, nil
}

func (s *Store) DeleteAdminSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE id = ?`, id)
	return err
}

func (s *Store) DeleteAllAdminSessions(exceptID string) error {
	if exceptID != "" {
		_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE id != ?`, exceptID)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM admin_sessions`)
	return err
}

// --- Dynamic Nodes ---

func (s *Store) SeedNodesFromConfig(nodes []config.NodeSpec) error {
	var cnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM nodes`).Scan(&cnt); err != nil || cnt > 0 {
		return err
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	for i, n := range nodes {
		id := n.ID
		if id == "" {
			id = fmt.Sprintf("node_%d", i+1)
		}
		xrayCont := "xray"
		if n.Host == "local" {
			xrayCont = "3x-ui"
		}
		wgCmd := n.WGCmd
		if wgCmd == "" {
			wgCmd = "awg"
		}
		iface := n.Iface
		if iface == "" {
			iface = "awg0"
		}
		_, err := s.db.Exec(`
			INSERT OR IGNORE INTO nodes (id, name, container, iface, alias, host, port, ssh_user, agent_url, wg_cmd, xray_container, enabled, sort_order, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
			id, n.Name, n.Container, iface, n.Alias, n.Host, n.PortStr(), n.User, n.AgentURL, wgCmd, xrayCont, i+1, now)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) ListNodes() ([]ManagedNode, error) {
	rows, err := s.db.Query(`SELECT id, name, container, iface, alias, host, port, ssh_user, agent_url, wg_cmd, xray_container, enabled, sort_order, created_at FROM nodes ORDER BY sort_order ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ManagedNode{}
	for rows.Next() {
		var n ManagedNode
		var en int
		if rows.Scan(&n.ID, &n.Name, &n.Container, &n.Iface, &n.Alias, &n.Host, &n.Port, &n.User, &n.AgentURL, &n.WGCmd, &n.XrayContainer, &en, &n.SortOrder, &n.CreatedAt) == nil {
			n.Enabled = en != 0
			out = append(out, n)
		}
	}
	return out, nil
}

func (s *Store) UpsertNode(n ManagedNode) error {
	if n.CreatedAt == "" {
		n.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	if n.Container == "" {
		n.Container = n.Name
	}
	if n.Name == "" {
		n.Name = n.Container
	}
	if n.Iface == "" {
		n.Iface = "awg0"
	}
	if n.WGCmd == "" {
		n.WGCmd = "awg"
	}
	en := 0
	if n.Enabled {
		en = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO nodes (id, name, container, iface, alias, host, port, ssh_user, agent_url, wg_cmd, xray_container, enabled, sort_order, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			container = excluded.container,
			iface = excluded.iface,
			alias = excluded.alias,
			host = excluded.host,
			port = excluded.port,
			ssh_user = excluded.ssh_user,
			agent_url = excluded.agent_url,
			wg_cmd = excluded.wg_cmd,
			xray_container = excluded.xray_container,
			enabled = excluded.enabled,
			sort_order = excluded.sort_order`,
		n.ID, n.Name, n.Container, n.Iface, n.Alias, n.Host, n.Port, n.User, n.AgentURL, n.WGCmd, n.XrayContainer, en, n.SortOrder, n.CreatedAt)
	return err
}

func (s *Store) DeleteNode(id string) error {
	_, err := s.db.Exec(`DELETE FROM nodes WHERE id = ?`, id)
	return err
}

// --- VLESS Clients ---

func (s *Store) ListVLESSClients() ([]VLESSClient, error) {
	rows, err := s.db.Query(`SELECT uuid, email, node_id, inbound_id, tg_user_id, alias, paid_until, enabled, up_bytes, down_bytes, vless_uri, created_at FROM vless_clients ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VLESSClient{}
	for rows.Next() {
		var c VLESSClient
		var tg sql.NullInt64
		var en int
		if rows.Scan(&c.UUID, &c.Email, &c.NodeID, &c.InboundID, &tg, &c.Alias, &c.PaidUntil, &en, &c.UpBytes, &c.DownBytes, &c.VLESSURI, &c.CreatedAt) == nil {
			if tg.Valid {
				v := tg.Int64
				c.TGUserID = &v
			}
			c.Enabled = en != 0
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Store) UpsertVLESSClient(c VLESSClient) error {
	if c.CreatedAt == "" {
		c.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	en := 0
	if c.Enabled {
		en = 1
	}
	var tg any
	if c.TGUserID != nil {
		tg = *c.TGUserID
	}
	_, err := s.db.Exec(`
		INSERT INTO vless_clients (uuid, email, node_id, inbound_id, tg_user_id, alias, paid_until, enabled, up_bytes, down_bytes, vless_uri, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(uuid) DO UPDATE SET
			email = excluded.email,
			node_id = excluded.node_id,
			inbound_id = excluded.inbound_id,
			tg_user_id = excluded.tg_user_id,
			alias = excluded.alias,
			paid_until = excluded.paid_until,
			enabled = excluded.enabled,
			up_bytes = excluded.up_bytes,
			down_bytes = excluded.down_bytes,
			vless_uri = excluded.vless_uri`,
		c.UUID, c.Email, c.NodeID, c.InboundID, tg, c.Alias, c.PaidUntil, en, c.UpBytes, c.DownBytes, c.VLESSURI, c.CreatedAt)
	return err
}

func (s *Store) DeleteVLESSClient(uuid string) error {
	_, err := s.db.Exec(`DELETE FROM vless_clients WHERE uuid = ?`, uuid)
	return err
}
