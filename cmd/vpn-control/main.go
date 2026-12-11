package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/bot"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/cli"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tasks"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/webapp"
)

func acquirePIDLock(pidPath string) *os.File {
	f, err := os.OpenFile(pidPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		log.Fatalf("Процесс уже запущен (flock %s): %v", pidPath, err)
	}
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(strconv.Itoa(os.Getpid()))
	return f
}

func startWebhookMonitor(ctx context.Context, cfg *config.Config, tg *tgapi.Client) {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = config.LoadDotEnv(cfg.EnvPath)
				curBase := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")
				if curBase == "" {
					continue
				}
				want := curBase + "/webhook/telegram"
				if info, ierr := tg.GetWebhookInfo(); ierr == nil && info.URL != want {
					log.Printf("Webhook рассинхронизирован (%q != %q), восстанавливаю...", info.URL, want)
					_, _ = tg.SetWebhook(want, strings.TrimSpace(os.Getenv("WEBHOOK_SECRET")), 40)
				}
			}
		}
	}()
}

func runSetAdminCLI(baseDir string, args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "Использование: vpn-control set-admin <username> <password>")
		return 1
	}
	u, p := strings.TrimSpace(args[0]), args[1]
	if len(u) < 3 || len(p) < 8 {
		fmt.Fprintln(os.Stderr, "Логин: от 3 символов, пароль: от 8 символов")
		return 1
	}
	cfg, err := config.Load(baseDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка конфигурации: %v\n", err)
		return 1
	}
	store, err := db.Open(cfg.DBFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка БД: %v\n", err)
		return 1
	}
	defer store.Close()
	hash, err := webapp.HashPassword(p)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка хеширования: %v\n", err)
		return 1
	}
	if err := store.UpsertAdminAccount(u, hash); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка сохранения: %v\n", err)
		return 1
	}
	fmt.Printf("✓ Учётная запись администратора '%s' успешно сохранена!\n", u)
	return 0
}

func runSetWebhookCLI(baseDir, explicitURL string) int {
	cfg, err := config.Load(baseDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[vpn-control set-webhook] ошибка конфигурации: %v\n", err)
		return 1
	}
	whBase := strings.TrimRight(strings.TrimSpace(explicitURL), "/")
	if whBase == "" {
		whBase = strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")
	}
	if whBase == "" {
		fmt.Fprintln(os.Stderr, "[vpn-control set-webhook] WEBHOOK_URL пуст")
		return 1
	}
	fullURL := whBase + "/webhook/telegram"
	secret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
	tg := tgapi.New(cfg.Token)
	_ = tg.DeleteWebhook()
	for attempt := 1; attempt <= 10; attempt++ {
		time.Sleep(2 * time.Second)
		ok, werr := tg.SetWebhook(fullURL, secret, 40)
		if werr == nil && ok {
			fmt.Printf("[vpn-control set-webhook] Webhook зарегистрирован (попытка %d): %s (secret=%v)\n", attempt, fullURL, secret != "")
			return 0
		}
		fmt.Printf("[vpn-control set-webhook] Попытка %d завершилась ошибкой (%v), повтор через 2с...\n", attempt, werr)
	}
	fmt.Fprintln(os.Stderr, "[vpn-control set-webhook] ОШИБКА: не удалось зарегистрировать Webhook за 10 попыток!")
	return 1
}

func main() {
	baseDir, _ := os.Getwd()
	sub := "serve"
	var flagPort, flagURL string
	for i := 1; i < len(os.Args); i++ {
		a := os.Args[i]
		if a == "--port" && i+1 < len(os.Args) {
			flagPort = os.Args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--port=") {
			flagPort = strings.TrimPrefix(a, "--port=")
			continue
		}
		if i == 1 {
			sub = strings.ToLower(a)
			continue
		}
		if sub == "set-webhook" && flagURL == "" {
			flagURL = a
		}
	}

	switch sub {
	case "version", "--version", "-v":
		fmt.Printf("vpn-control v%s (Go)\n", config.BotVersion)
		return
	case "setup":
		os.Exit(cli.CmdSetup(baseDir))
	case "add-node", "add_node", "add":
		os.Exit(cli.CmdAddNode(baseDir))
	case "list-nodes", "list_nodes", "list", "nodes":
		os.Exit(cli.CmdListNodes(baseDir))
	case "test", "status", "check":
		os.Exit(cli.CmdTest(baseDir))
	case "set-webhook":
		os.Exit(runSetWebhookCLI(baseDir, flagURL))
	case "pki":
		os.Exit(cli.RunPKI(baseDir, os.Args[2:]))
	case "set-admin":
		os.Exit(runSetAdminCLI(baseDir, os.Args[2:]))
	case "serve", "bot":
		// handled below
	default:
		fmt.Fprintf(os.Stderr, "Неизвестная команда: %s\nДоступные команды: serve, bot, set-webhook, set-admin, pki, setup, add-node, list-nodes, test, version\n", sub)
		os.Exit(1)
	}

	cfg, err := config.Load(baseDir)
	if err != nil {
		log.Fatalf("Ошибка конфигурации: %v", err)
	}

	pidPath := cfg.PIDFile
	if sub == "serve" && os.Getenv("PID_FILE") == "" {
		pidPath = filepath.Join(cfg.DataDir, "vpn_webapp.pid")
	}
	lockFile := acquirePIDLock(pidPath)
	if lockFile != nil {
		defer func() {
			_ = lockFile.Close()
			_ = os.Remove(pidPath)
		}()
	}

	store, err := db.Open(cfg.DBFile)
	if err != nil {
		log.Fatalf("Ошибка открытия БД: %v", err)
	}
	defer store.Close()

	// Seed SQLite nodes table from .env on first boot and load enabled DB nodes
	_ = store.SeedNodesFromConfig(cfg.Nodes)
	if managed, merr := store.ListNodes(); merr == nil && len(managed) > 0 {
		var enabled []config.NodeSpec
		for _, m := range managed {
			if m.Enabled {
				enabled = append(enabled, m.ToNodeSpec())
			}
		}
		if len(enabled) > 0 {
			cfg.Nodes = enabled
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tg := tgapi.New(cfg.Token)
	eng := vpn.NewEngine(cfg, store)
	tm := tasks.NewManager(cfg, store, eng, tg)
	router := bot.NewRouter(cfg, store, eng, tg, tm)

	useWebhookStr := strings.ToLower(os.Getenv("USE_WEBHOOK"))
	if useWebhookStr == "" {
		useWebhookStr = "true"
	}
	wantWebhook := useWebhookStr == "true" || useWebhookStr == "1" || useWebhookStr == "yes"
	whBase := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")

	var webHandler *webapp.Server
	var httpSrv *http.Server

	if sub == "serve" {
		// Primary WebApp CRM + Client Mini App + /webhook/telegram + Background Scheduler
		tm.Start(ctx)
		go func() {
			eng.AutoApplyQoS()
			_ = eng.GetVPNStats(true)
		}()

		// Only start polling inside `serve` if webhook mode is disabled AND `DISABLE_BOT_POLLING` is not set
		if (!wantWebhook || whBase == "") && os.Getenv("DISABLE_BOT_POLLING") != "1" {
			log.Printf("WEBHOOK_URL не задан: запуск встроенного Long Polling (v%s)...", cfg.Version)
			go router.RunPolling(ctx)
		}

		// Built-in self-healing webhook monitor (allows running a single unified systemd service without vpn-bot)
		if wantWebhook && whBase != "" && os.Getenv("DISABLE_WEBHOOK_MONITOR") != "1" {
			startWebhookMonitor(ctx, cfg, tg)
		}

		bindHost := os.Getenv("WEBAPP_HOST")
		if bindHost == "" {
			bindHost = "127.0.0.1"
		}
		bindPort := flagPort
		if bindPort == "" {
			bindPort = os.Getenv("PORT")
		}
		if bindPort == "" {
			bindPort = os.Getenv("WEBAPP_PORT")
		}
		if bindPort == "" {
			bindPort = "8080"
		}
		addr := bindHost + ":" + bindPort
		webHandler = webapp.NewServer(cfg, store, eng, tg)
		httpSrv = &http.Server{
			Addr:              addr,
			Handler:           webHandler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		det := "Go net/http + Webhook + Scheduler started on " + addr
		store.LogAudit("WEBAPP_START", nil, &det, nil)
		go func() {
			log.Printf("VPN Control WebApp CRM & Mini App v%s слушает %s", cfg.Version, addr)
			if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("Ошибка HTTP-сервера: %v", err)
			}
		}()
	} else if sub == "bot" {
		// Bot companion service (`vpn-bot.service`): Webhook Monitor (or Polling fallback when webhook disabled)
		if wantWebhook && whBase != "" {
			fullWH := whBase + "/webhook/telegram"
			secret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
			registered := false
			for attempt := 1; attempt <= 6; attempt++ {
				info, ierr := tg.GetWebhookInfo()
				if ierr == nil && info.URL == fullWH {
					if secret != "" {
						_, _ = tg.SetWebhook(fullWH, secret, 40)
					}
					log.Printf("Webhook уже активен: %s", fullWH)
					registered = true
					break
				}
				_ = tg.DeleteWebhook()
				time.Sleep(time.Second)
				if ok, serr := tg.SetWebhook(fullWH, secret, 40); serr == nil && ok {
					log.Printf("Webhook зарегистрирован: %s (попытка %d)", fullWH, attempt)
					registered = true
					break
				}
				time.Sleep(3 * time.Second)
			}
			det := fmt.Sprintf("Mode: Webhook Monitor, v%s (Go)", cfg.Version)
			store.LogAudit("BOT_START", nil, &det, nil)
			log.Printf("VPN Bot v%s (Go) запущен в режиме монитора Webhook (%v).", cfg.Version, registered)

			// Self-healing webhook monitor every 60s
			go func() {
				ticker := time.NewTicker(60 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						_ = config.LoadDotEnv(cfg.EnvPath)
						curBase := strings.TrimRight(strings.TrimSpace(os.Getenv("WEBHOOK_URL")), "/")
						if curBase == "" {
							continue
						}
						want := curBase + "/webhook/telegram"
						if info, ierr := tg.GetWebhookInfo(); ierr == nil && info.URL != want {
							log.Printf("Webhook рассинхронизирован (%q != %q), восстанавливаю...", info.URL, want)
							_, _ = tg.SetWebhook(want, strings.TrimSpace(os.Getenv("WEBHOOK_SECRET")), 40)
						}
					}
				}
			}()
		} else {
			tm.Start(ctx)
			eng.AutoApplyQoS()
			det := fmt.Sprintf("Mode: Polling, v%s (Go)", cfg.Version)
			store.LogAudit("BOT_START", nil, &det, nil)
			log.Printf("VPN Bot v%s (Go) запущен в режиме Long Polling.", cfg.Version)
			go router.RunPolling(ctx)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	sig := <-sigCh
	log.Printf("Получен сигнал %v, корректное завершение...", sig)
	cancel()
	if webHandler != nil {
		webHandler.CloseSSE()
	}
	if httpSrv != nil {
		shCtx, shCancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = httpSrv.Shutdown(shCtx)
		shCancel()
	}
	if sub == "bot" {
		det := fmt.Sprintf("signal=%v", sig)
		store.LogAudit("BOT_SHUTDOWN", nil, &det, nil)
	}
}
