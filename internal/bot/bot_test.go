package bot

import (
	"bytes"
	"image/png"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/charts"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tasks"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

func setupBotTest(t *testing.T) (*Router, *db.Store, *config.Config, *[]tgapi.SentRecord) {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("BOT_TOKEN", "123456:test_bot_token")
	t.Setenv("ADMIN_ID", "100001")
	t.Setenv("BACKUP_ENCRYPTION_KEY", "")

	cfg, err := config.Load(tmp)
	if err != nil {
		t.Fatal(err)
	}
	store, err := db.Open(filepath.Join(tmp, "vpn_bot.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	var sent []tgapi.SentRecord
	tg := tgapi.New(cfg.Token)
	tg.MockHook = func(rec tgapi.SentRecord) error {
		sent = append(sent, rec)
		return nil
	}
	eng := vpn.NewEngine(cfg, store)
	eng.MockVPNStats = func() []vpn.PeerStat { return nil }
	tm := tasks.NewManager(cfg, store, eng, tg)
	rt := NewRouter(cfg, store, eng, tg, tm)
	return rt, store, cfg, &sent
}

func TestBotVersionDeveloperInfoAndPureGoPNGChart(t *testing.T) {
	rt, _, cfg, _ := setupBotTest(t)
	if cfg.Version != config.BotVersion {
		t.Fatalf("version = %q, want %q", cfg.Version, config.BotVersion)
	}
	about := rt.AboutText()
	for _, want := range []string{"v" + config.BotVersion, cfg.DeveloperName, cfg.DeveloperURL, "AGPL-3.0"} {
		if !strings.Contains(about, want) {
			t.Errorf("AboutText missing %q: %s", want, about)
		}
	}

	t.Setenv("WEBHOOK_URL", "https://panel.example.com")
	menu := rt.clientInlineMenu()
	if len(menu.InlineKeyboard) != 1 || len(menu.InlineKeyboard[0]) != 1 || menu.InlineKeyboard[0][0].WebApp == nil {
		t.Fatalf("expected single WebApp button when WEBHOOK_URL set, got %+v", menu.InlineKeyboard)
	}
	t.Setenv("WEBHOOK_URL", "")
	fallback := rt.clientInlineMenu()
	if len(fallback.InlineKeyboard) != 1 || fallback.InlineKeyboard[0][0].CallbackData != "client_support" {
		t.Fatalf("expected single support fallback button when WEBHOOK_URL empty, got %+v", fallback.InlineKeyboard)
	}

	now := time.Now().Unix()
	rows := []db.ServerStat{
		{Timestamp: now - 3600, CPU: 15.2, RAM: 42.0},
		{Timestamp: now - 1800, CPU: 68.5, RAM: 51.3},
		{Timestamp: now, CPU: 24.0, RAM: 48.7},
	}
	rawPNG, err := charts.RenderLoadChartPNG(rows)
	if err != nil || len(rawPNG) == 0 {
		t.Fatalf("RenderLoadChartPNG failed: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(rawPNG))
	if err != nil {
		t.Fatalf("invalid PNG generated: %v", err)
	}
	if img.Bounds().Dx() != 960 || img.Bounds().Dy() != 480 {
		t.Fatalf("unexpected chart size: %v", img.Bounds())
	}
}

func TestBackupBlocksUnencryptedDBWhenKeyMissing(t *testing.T) {
	_, _, cfg, sent := setupBotTest(t)
	cfg.BackupEncryptionKey = ""
	t.Setenv("BACKUP_ENCRYPTION_KEY", "")

	tasks.SendBackupArchive(cfg, &tgapi.Client{
		MockHook: func(rec tgapi.SentRecord) error {
			*sent = append(*sent, rec)
			return nil
		},
	}, 123, "Test")

	warned := false
	for _, s := range *sent {
		if strings.HasSuffix(s.FileName, ".db") {
			t.Fatalf("SECURITY VIOLATION: unencrypted .db file sent when BACKUP_ENCRYPTION_KEY is missing: %+v", s)
		}
		if strings.Contains(s.Text, "BACKUP_ENCRYPTION_KEY") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected warning mentioning BACKUP_ENCRYPTION_KEY, got %+v", *sent)
	}
}

func TestClientBotRenameIDORBlocked(t *testing.T) {
	rt, store, _, sent := setupBotTest(t)
	attackerID := int64(999000111)
	ownerID := int64(777111222)
	ownerIP := "10.8.0.243"

	_, _ = store.UpdateUserField(ownerIP, "tg_user_id", ownerID)
	_, _ = store.UpdateUserField(ownerIP, "client_alias", "OriginalName")
	rt.SetGroupMemberCacheForTest(attackerID, true, time.Minute)

	rt.HandleUpdate(tgapi.Update{
		UpdateID: 1,
		CallbackQuery: &tgapi.CallbackQuery{
			ID:   "cb1",
			From: tgapi.User{ID: attackerID, Username: "attacker", FirstName: "Atk"},
			Data: "client_rename_do|" + ownerIP,
			Message: &tgapi.Message{
				MessageID: 1,
				Chat:      tgapi.Chat{ID: attackerID, Type: "private"},
			},
		},
	})

	// 1. Legacy inline callback must not enter rename step
	if _, hasStep := rt.popStep(attackerID); hasStep {
		t.Fatal("legacy client_rename_do callback must not arm rename step")
	}

	// 2. Direct rename step attempt against another user's IP must be blocked
	*sent = nil
	rt.setStep(attackerID, "rename", ownerIP)
	rt.HandleUpdate(tgapi.Update{
		UpdateID: 2,
		Message: &tgapi.Message{
			MessageID: 2,
			Chat:      tgapi.Chat{ID: attackerID, Type: "private"},
			From:      &tgapi.User{ID: attackerID, Username: "attacker", FirstName: "Atk"},
			Text:      "HackedName",
		},
	})
	blocked := false
	for _, rec := range *sent {
		if rec.Method == "sendMessage" && strings.Contains(rec.Text, "Ошибка доступа") {
			blocked = true
		}
	}
	if !blocked {
		t.Fatalf("IDOR rename step was not blocked: sent=%+v", *sent)
	}
}
