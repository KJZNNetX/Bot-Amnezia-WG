package db

import (
	"path/filepath"
	"testing"
	"time"
)

func TestStoreUsersBillingTicketsAuditAndStats(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer store.Close()

	// 1. Settings CRUD
	if err := store.SetSetting("payment_bank", "TestBank"); err != nil {
		t.Fatalf("SetSetting failed: %v", err)
	}
	if got := store.GetSetting("payment_bank", "Fallback"); got != "TestBank" {
		t.Fatalf("GetSetting = %q, want TestBank", got)
	}
	if got := store.GetSetting("missing_key", "DefaultVal"); got != "DefaultVal" {
		t.Fatalf("GetSetting fallback = %q, want DefaultVal", got)
	}

	// 2. User insert + allowlist validation
	ip := "10.8.0.10"
	if err := store.InsertNewPeerUser(ip, "Alice", "Primary Node"); err != nil {
		t.Fatalf("InsertNewPeerUser failed: %v", err)
	}
	if ok, err := store.UpdateUserField(ip, "nonexistent_col; DROP TABLE users;--", "x"); ok || err == nil {
		t.Fatalf("expected invalid column rejection, got ok=%v err=%v", ok, err)
	}
	if ok, err := store.UpdateUserField(ip, "speed_limit", "50"); !ok || err != nil {
		t.Fatalf("UpdateUserField speed_limit failed: ok=%v err=%v", ok, err)
	}

	// 3. Telegram binding & billing extension
	const tgID int64 = 777001
	if err := store.BindTGToIP(ip, tgID); err != nil {
		t.Fatalf("BindTGToIP failed: %v", err)
	}
	devs, err := store.GetDevicesByTGID(tgID)
	if err != nil || len(devs) != 1 || devs[0].IPAddress != ip {
		t.Fatalf("GetDevicesByTGID = %+v, err=%v", devs, err)
	}
	newISO, err := store.ExtendPaidUntilForTG(tgID, 30)
	if err != nil || newISO == "" {
		t.Fatalf("ExtendPaidUntilForTG failed: iso=%q err=%v", newISO, err)
	}
	parsed, err := ParsePaidUntil(newISO)
	if err != nil {
		t.Fatalf("ParsePaidUntil(%q) failed: %v", newISO, err)
	}
	if time.Until(parsed) < 28*24*time.Hour {
		t.Fatalf("expected extended date ~30d ahead, got %v", parsed)
	}

	// 4. Tickets lifecycle
	tid, err := store.CreateTicket(tgID, "@alice", "Need help")
	if err != nil || tid <= 0 {
		t.Fatalf("CreateTicket failed: id=%d err=%v", tid, err)
	}
	if err := store.ReplyTicket(tid, "Resolved!"); err != nil {
		t.Fatalf("ReplyTicket failed: %v", err)
	}
	if err := store.CloseTicket(tid); err != nil {
		t.Fatalf("CloseTicket failed: %v", err)
	}
	closed, err := store.GetTickets("closed")
	if err != nil || len(closed) != 1 || closed[0].ID != tid {
		t.Fatalf("GetTickets(closed) = %+v, err=%v", closed, err)
	}

	// 5. Audit log & Server stats
	det := "unit_test"
	aid := int64(1)
	store.LogAudit("TEST_ACTION", &ip, &det, &aid)
	logs, err := store.GetAuditLog(10)
	if err != nil || len(logs) == 0 || logs[0].Action != "TEST_ACTION" {
		t.Fatalf("GetAuditLog = %+v, err=%v", logs, err)
	}

	if err := store.LogServerStat("node1", 22.5, 48.0, 1.5, 0.8); err != nil {
		t.Fatalf("LogServerStat failed: %v", err)
	}
	hist, err := store.GetServerHistory("node1", 24)
	if err != nil || len(hist) != 1 || hist[0].CPU != 22.5 {
		t.Fatalf("GetServerHistory = %+v, err=%v", hist, err)
	}
}
