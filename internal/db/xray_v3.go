package db

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// XrayInbound represents a natively managed Xray-core inbound (VLESS/VMess/Trojan + Reality/TLS).
type XrayInbound struct {
	ID          int64  `json:"id"`
	NodeID      string `json:"node_id"`
	Tag         string `json:"tag"`
	Remark      string `json:"remark"`
	Protocol    string `json:"protocol"` // vless, trojan, vmess
	Listen      string `json:"listen"`   // default "0.0.0.0"
	Port        int    `json:"port"`
	Network     string `json:"network"`     // tcp, ws, grpc, xhttp
	Security    string `json:"security"`    // reality, none
	SNI         string `json:"sni"`         // e.g. www.google.com
	Dest        string `json:"dest"`        // e.g. www.google.com:443
	PrivateKey  string `json:"private_key"` // X25519 base64url raw private key
	PublicKey   string `json:"public_key"`  // X25519 base64url raw public key
	ShortIDs    string `json:"short_ids"`   // comma-separated hex shortIds
	Fingerprint string `json:"fingerprint"` // chrome, firefox, safari, random
	Path        string `json:"path"`        // for ws / xhttp
	ServiceName string `json:"service_name"`
	Flow        string `json:"flow"` // xtls-rprx-vision
	Sniffing    bool   `json:"sniffing"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   string `json:"created_at"`
}

// XrayClient represents a natively managed client inside an XrayInbound with quota, expiry, and subscription token.
type XrayClient struct {
	UUID      string `json:"uuid"`
	InboundID int64  `json:"inbound_id"`
	Email     string `json:"email"`
	Alias     string `json:"alias"`
	SubToken  string `json:"sub_token"`
	Flow      string `json:"flow"`
	LimitGB   int64  `json:"limit_gb"` // 0 = unlimited
	PaidUntil string `json:"paid_until"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
	Enabled   bool   `json:"enabled"`
	TGUserID  *int64 `json:"tg_user_id"`
	CreatedAt string `json:"created_at"`
}

// InitXrayV3Schema creates tables for native Xray-core inbound and client management.
func (s *Store) InitXrayV3Schema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS xray_inbounds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT DEFAULT 'local',
			tag TEXT UNIQUE NOT NULL,
			remark TEXT NOT NULL,
			protocol TEXT DEFAULT 'vless',
			listen TEXT DEFAULT '0.0.0.0',
			port INTEGER NOT NULL,
			network TEXT DEFAULT 'tcp',
			security TEXT DEFAULT 'reality',
			sni TEXT DEFAULT 'www.google.com',
			dest TEXT DEFAULT 'www.google.com:443',
			private_key TEXT DEFAULT '',
			public_key TEXT DEFAULT '',
			short_ids TEXT DEFAULT '',
			fingerprint TEXT DEFAULT 'chrome',
			path TEXT DEFAULT '/',
			service_name TEXT DEFAULT '',
			flow TEXT DEFAULT 'xtls-rprx-vision',
			sniffing INTEGER DEFAULT 1,
			enabled INTEGER DEFAULT 1,
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS xray_clients (
			uuid TEXT PRIMARY KEY,
			inbound_id INTEGER NOT NULL,
			email TEXT UNIQUE NOT NULL,
			alias TEXT DEFAULT '',
			sub_token TEXT NOT NULL,
			flow TEXT DEFAULT 'xtls-rprx-vision',
			limit_gb INTEGER DEFAULT 0,
			paid_until TEXT DEFAULT '',
			up_bytes INTEGER DEFAULT 0,
			down_bytes INTEGER DEFAULT 0,
			enabled INTEGER DEFAULT 1,
			tg_user_id INTEGER,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_xray_clients_sub ON xray_clients(sub_token)`,
		`CREATE INDEX IF NOT EXISTS idx_xray_clients_inb ON xray_clients(inbound_id)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("init xray v3 schema: %w", err)
		}
	}
	return nil
}

// --- Xray Inbounds ---

func (s *Store) ListXrayInbounds() ([]XrayInbound, error) {
	rows, err := s.db.Query(`SELECT id, node_id, tag, remark, protocol, listen, port, network, security, sni, dest, private_key, public_key, short_ids, fingerprint, path, service_name, flow, sniffing, enabled, created_at FROM xray_inbounds ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []XrayInbound{}
	for rows.Next() {
		var ib XrayInbound
		var sn, en int
		if rows.Scan(&ib.ID, &ib.NodeID, &ib.Tag, &ib.Remark, &ib.Protocol, &ib.Listen, &ib.Port, &ib.Network, &ib.Security, &ib.SNI, &ib.Dest, &ib.PrivateKey, &ib.PublicKey, &ib.ShortIDs, &ib.Fingerprint, &ib.Path, &ib.ServiceName, &ib.Flow, &sn, &en, &ib.CreatedAt) == nil {
			ib.Sniffing = sn != 0
			ib.Enabled = en != 0
			out = append(out, ib)
		}
	}
	return out, nil
}

func (s *Store) GetXrayInbound(id int64) (*XrayInbound, error) {
	var ib XrayInbound
	var sn, en int
	err := s.db.QueryRow(`SELECT id, node_id, tag, remark, protocol, listen, port, network, security, sni, dest, private_key, public_key, short_ids, fingerprint, path, service_name, flow, sniffing, enabled, created_at FROM xray_inbounds WHERE id = ? LIMIT 1`, id).
		Scan(&ib.ID, &ib.NodeID, &ib.Tag, &ib.Remark, &ib.Protocol, &ib.Listen, &ib.Port, &ib.Network, &ib.Security, &ib.SNI, &ib.Dest, &ib.PrivateKey, &ib.PublicKey, &ib.ShortIDs, &ib.Fingerprint, &ib.Path, &ib.ServiceName, &ib.Flow, &sn, &en, &ib.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ib.Sniffing = sn != 0
	ib.Enabled = en != 0
	return &ib, nil
}

func (s *Store) SaveXrayInbound(ib *XrayInbound) error {
	if ib.CreatedAt == "" {
		ib.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	if ib.Listen == "" {
		ib.Listen = "0.0.0.0"
	}
	if ib.Protocol == "" {
		ib.Protocol = "vless"
	}
	if ib.Network == "" {
		ib.Network = "tcp"
	}
	if ib.Security == "" {
		ib.Security = "reality"
	}
	if ib.Fingerprint == "" {
		ib.Fingerprint = "chrome"
	}
	sn, en := 0, 0
	if ib.Sniffing {
		sn = 1
	}
	if ib.Enabled {
		en = 1
	}
	if ib.ID > 0 {
		_, err := s.db.Exec(`
			UPDATE xray_inbounds SET node_id=?, tag=?, remark=?, protocol=?, listen=?, port=?, network=?, security=?, sni=?, dest=?, private_key=?, public_key=?, short_ids=?, fingerprint=?, path=?, service_name=?, flow=?, sniffing=?, enabled=?
			WHERE id=?`,
			ib.NodeID, ib.Tag, ib.Remark, ib.Protocol, ib.Listen, ib.Port, ib.Network, ib.Security, ib.SNI, ib.Dest, ib.PrivateKey, ib.PublicKey, ib.ShortIDs, ib.Fingerprint, ib.Path, ib.ServiceName, ib.Flow, sn, en, ib.ID)
		return err
	}
	res, err := s.db.Exec(`
		INSERT INTO xray_inbounds (node_id, tag, remark, protocol, listen, port, network, security, sni, dest, private_key, public_key, short_ids, fingerprint, path, service_name, flow, sniffing, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ib.NodeID, ib.Tag, ib.Remark, ib.Protocol, ib.Listen, ib.Port, ib.Network, ib.Security, ib.SNI, ib.Dest, ib.PrivateKey, ib.PublicKey, ib.ShortIDs, ib.Fingerprint, ib.Path, ib.ServiceName, ib.Flow, sn, en, ib.CreatedAt)
	if err != nil {
		return err
	}
	ib.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ToggleXrayInbound(id int64) (bool, error) {
	ib, err := s.GetXrayInbound(id)
	if err != nil || ib == nil {
		return false, fmt.Errorf("inbound not found")
	}
	ib.Enabled = !ib.Enabled
	return ib.Enabled, s.SaveXrayInbound(ib)
}

func (s *Store) DeleteXrayInbound(id int64) error {
	_, _ = s.db.Exec(`DELETE FROM xray_clients WHERE inbound_id = ?`, id)
	_, err := s.db.Exec(`DELETE FROM xray_inbounds WHERE id = ?`, id)
	return err
}

// --- Xray Clients ---

func (s *Store) ListXrayClients(inboundID int64) ([]XrayClient, error) {
	q := `SELECT uuid, inbound_id, email, alias, sub_token, flow, limit_gb, paid_until, up_bytes, down_bytes, enabled, tg_user_id, created_at FROM xray_clients`
	var args []any
	if inboundID > 0 {
		q += ` WHERE inbound_id = ?`
		args = append(args, inboundID)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []XrayClient{}
	for rows.Next() {
		var c XrayClient
		var en int
		var tg sql.NullInt64
		if rows.Scan(&c.UUID, &c.InboundID, &c.Email, &c.Alias, &c.SubToken, &c.Flow, &c.LimitGB, &c.PaidUntil, &c.UpBytes, &c.DownBytes, &en, &tg, &c.CreatedAt) == nil {
			c.Enabled = en != 0
			if tg.Valid {
				v := tg.Int64
				c.TGUserID = &v
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Store) ListXrayClientsBySubToken(token string) ([]XrayClient, error) {
	rows, err := s.db.Query(`SELECT uuid, inbound_id, email, alias, sub_token, flow, limit_gb, paid_until, up_bytes, down_bytes, enabled, tg_user_id, created_at FROM xray_clients WHERE sub_token = ?`, strings.TrimSpace(token))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []XrayClient{}
	for rows.Next() {
		var c XrayClient
		var en int
		var tg sql.NullInt64
		if rows.Scan(&c.UUID, &c.InboundID, &c.Email, &c.Alias, &c.SubToken, &c.Flow, &c.LimitGB, &c.PaidUntil, &c.UpBytes, &c.DownBytes, &en, &tg, &c.CreatedAt) == nil {
			c.Enabled = en != 0
			if tg.Valid {
				v := tg.Int64
				c.TGUserID = &v
			}
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Store) SaveXrayClient(c XrayClient) error {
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
		INSERT INTO xray_clients (uuid, inbound_id, email, alias, sub_token, flow, limit_gb, paid_until, up_bytes, down_bytes, enabled, tg_user_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(uuid) DO UPDATE SET
			inbound_id=excluded.inbound_id, email=excluded.email, alias=excluded.alias, sub_token=excluded.sub_token,
			flow=excluded.flow, limit_gb=excluded.limit_gb, paid_until=excluded.paid_until, enabled=excluded.enabled, tg_user_id=excluded.tg_user_id`,
		c.UUID, c.InboundID, c.Email, c.Alias, c.SubToken, c.Flow, c.LimitGB, c.PaidUntil, c.UpBytes, c.DownBytes, en, tg, c.CreatedAt)
	return err
}

func (s *Store) ToggleXrayClient(uuid string) (bool, error) {
	var en int
	if err := s.db.QueryRow(`SELECT enabled FROM xray_clients WHERE uuid = ?`, uuid).Scan(&en); err != nil {
		return false, err
	}
	next := 1
	if en != 0 {
		next = 0
	}
	_, err := s.db.Exec(`UPDATE xray_clients SET enabled = ? WHERE uuid = ?`, next, uuid)
	return next != 0, err
}

func (s *Store) ResetXrayClientTraffic(uuid string) error {
	_, err := s.db.Exec(`UPDATE xray_clients SET up_bytes = 0, down_bytes = 0 WHERE uuid = ?`, uuid)
	return err
}

func (s *Store) AddXrayClientTraffic(email string, upDelta, downDelta int64) error {
	if upDelta == 0 && downDelta == 0 {
		return nil
	}
	_, err := s.db.Exec(`UPDATE xray_clients SET up_bytes = up_bytes + ?, down_bytes = down_bytes + ? WHERE email = ?`, upDelta, downDelta, email)
	return err
}

func (s *Store) DeleteXrayClient(uuid string) error {
	_, err := s.db.Exec(`DELETE FROM xray_clients WHERE uuid = ?`, uuid)
	return err
}
