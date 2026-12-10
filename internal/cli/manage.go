// Package cli implements interactive management subcommands matching manage.py.
package cli

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

func CountryFlag(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
		r1 := rune(0x1F1E6 + int(cc[0]-'A'))
		r2 := rune(0x1F1E6 + int(cc[1]-'A'))
		return string([]rune{r1, r2})
	}
	return "🌐"
}

func SuggestNodeName(host string, index int) string {
	role := "Remote"
	if index == 1 {
		role = "Main"
	}
	fallback := fmt.Sprintf("🌐 Node %d (%s)", index, role)
	target := strings.TrimSpace(host)
	if target == "local" {
		target = ""
	}
	u := "https://ipwho.is/?fields=success,country_code"
	if target != "" {
		u = fmt.Sprintf("https://ipwho.is/%s?fields=success,country_code", target)
	}
	cli := &http.Client{Timeout: 2500 * time.Millisecond}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return fallback
	}
	req.Header.Set("User-Agent", "vpn-control-setup/1.1")
	resp, err := cli.Do(req)
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	var data struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
	}
	if json.NewDecoder(resp.Body).Decode(&data) == nil && data.Success && data.CountryCode != "" {
		cc := strings.ToUpper(data.CountryCode)
		return fmt.Sprintf("%s %s Node %d", CountryFlag(cc), cc, index)
	}
	return fallback
}

func writeEnvKey(envFile, key, value string) error {
	var lines []string
	if raw, err := os.ReadFile(envFile); err == nil {
		lines = strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
	}
	re := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(key) + `\s*=`)
	found := false
	for i, l := range lines {
		if re.MatchString(l) {
			lines[i] = fmt.Sprintf(`%s="%s"`, key, value)
			found = true
		}
	}
	if !found {
		lines = append(lines, fmt.Sprintf(`%s="%s"`, key, value))
	}
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(envFile, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Chmod(envFile, 0o600)
}

func prompt(rd *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Printf("%s [%s]: ", label, def)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, _ := rd.ReadString('\n')
	val := strings.TrimSpace(line)
	if val == "" {
		return def
	}
	return val
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func CmdListNodes(baseDir string) int {
	fmt.Println("\n============================================================")
	fmt.Println("   🚀 Список настроенных VPN-серверов")
	fmt.Println("============================================================")
	cfg, err := config.Load(baseDir)
	if err != nil {
		fmt.Printf("❌ Ошибка загрузки конфигурации: %v\n", err)
		return 1
	}
	if len(cfg.Nodes) == 0 {
		fmt.Println("Серверы не найдены в конфигурации! Выполните: vpn-control add-node")
		return 0
	}
	eng := vpn.NewEngine(cfg, nil)
	fmt.Printf("%-3s | %-25s | %-18s | %-15s | %-20s\n", "#", "Название", "Хост", "Контейнер", "Статус")
	fmt.Println(strings.Repeat("-", 90))
	for i := range cfg.Nodes {
		n := &cfg.Nodes[i]
		m := eng.GetNodeMetrics(n)
		st := "🔴 Офлайн"
		if m != nil {
			st = fmt.Sprintf("🟢 Онлайн (CPU %v%%, RAM %v%%)", m["cpu"], m["ram"])
		}
		fmt.Printf("%-3d | %-25s | %-18s | %-15s | %s\n", i+1, n.Alias, n.Host, n.Name, st)
	}
	return 0
}

func CmdTest(baseDir string) int {
	fmt.Println("\n============================================================")
	fmt.Println("   🚀 Диагностика системы (Self-Test — Go Static Runtime)")
	fmt.Println("============================================================")
	envFile := filepath.Join(baseDir, ".env")
	fmt.Print("1. Проверка конфигурации .env... ")
	if _, err := os.Stat(envFile); err != nil {
		fmt.Printf("ОШИБКА: файл %s не найден! Выполните: vpn-control setup\n", envFile)
		return 1
	}
	cfg, err := config.Load(baseDir)
	if err != nil {
		fmt.Printf("ОШИБКА: %v\n", err)
		return 1
	}
	fmt.Printf("OK (Admin ID: %d, Серверов: %d, Версия: v%s)\n", cfg.AdminID, len(cfg.Nodes), cfg.Version)

	fmt.Print("2. Проверка SQLite базы данных... ")
	store, err := db.Open(cfg.DBFile)
	if err != nil {
		fmt.Printf("ОШИБКА: %v\n", err)
		return 1
	}
	defer store.Close()
	users, err := store.GetAllUsers()
	if err != nil {
		fmt.Printf("ОШИБКА: %v\n", err)
		return 1
	}
	fmt.Printf("OK (%d абонентов зарегистрировано)\n", len(users))

	fmt.Println("3. Проверка нод...")
	return CmdListNodes(baseDir)
}

func CmdAddNode(baseDir string) int {
	rd := bufio.NewReader(os.Stdin)
	envFile := filepath.Join(baseDir, ".env")
	nextIdx := 1
	if raw, err := os.ReadFile(envFile); err == nil {
		re := regexp.MustCompile(`(?m)^\s*NODE_(\d+)\s*=`)
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			if n, err := strconv.Atoi(m[1]); err == nil && n >= nextIdx {
				nextIdx = n + 1
			}
		}
	}
	hostType := strings.ToLower(prompt(rd, "1. Это локальный или удаленный сервер? (remote/local)", "remote"))
	host, port, user := "local", "-", "-"
	if hostType != "local" {
		host = prompt(rd, "   IP-адрес или домен сервера", "")
		if host == "" {
			fmt.Println("❌ IP-адрес обязателен для удаленного сервера!")
			return 1
		}
		port = prompt(rd, "   SSH-порт", "22")
		user = prompt(rd, "   SSH-пользователь", "root")
	}
	suggested := SuggestNodeName(host, nextIdx)
	alias := prompt(rd, "2. Отображаемое имя", suggested)
	container := prompt(rd, "3. Имя Docker-контейнера", "amnezia-awg2")
	iface := prompt(rd, "4. Имя интерфейса", "awg0")

	key := fmt.Sprintf("NODE_%d", nextIdx)
	val := fmt.Sprintf("%s|%s|%s|%s|%s|%s", alias, host, port, user, container, iface)
	if err := writeEnvKey(envFile, key, val); err != nil {
		fmt.Printf("❌ Ошибка записи .env: %v\n", err)
		return 1
	}
	fmt.Printf("\n✓ Сервер записан в .env: %s=%s\n", key, val)
	return 0
}

func CmdSetup(baseDir string) int {
	rd := bufio.NewReader(os.Stdin)
	envFile := filepath.Join(baseDir, ".env")
	fmt.Println("\n============================================================")
	fmt.Println("   🚀 Мастер первоначальной настройки VPN Control (Go)")
	fmt.Println("============================================================")
	tok := prompt(rd, "Шаг 1: Введите токен Telegram-бота (от @BotFather)", "")
	for !strings.Contains(tok, ":") {
		tok = prompt(rd, "Токен должен содержать двоеточие. Введите токен", "")
	}
	adm := prompt(rd, "Шаг 2: Введите ваш числовой Telegram ID", "")
	for _, err := strconv.ParseInt(adm, 10, 64); err != nil; _, err = strconv.ParseInt(adm, 10, 64) {
		adm = prompt(rd, "Telegram ID должен состоять из цифр. Введите ID", "")
	}
	defCont := "amnezia-awg2"
	if out, err := exec.Command("docker", "ps", "--format", "{{.Names}}").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			l = strings.TrimSpace(l)
			if strings.Contains(l, "awg") || strings.Contains(l, "wireguard") {
				defCont = l
				break
			}
		}
	}
	cont := prompt(rd, "Шаг 3: Имя Docker-контейнера", defCont)
	srvName := prompt(rd, "Отображаемое имя сервера", SuggestNodeName("local", 1))

	_ = writeEnvKey(envFile, "BOT_TOKEN", tok)
	_ = writeEnvKey(envFile, "ADMIN_ID", adm)
	_ = writeEnvKey(envFile, "NODE_1", fmt.Sprintf("%s|local|22|root|%s|awg0", srvName, cont))

	raw, _ := os.ReadFile(envFile)
	txt := string(raw)
	for _, sk := range []string{"WEBHOOK_SECRET", "ADMIN_API_KEY", "BACKUP_ENCRYPTION_KEY"} {
		if !strings.Contains(txt, sk+"=") || strings.Contains(txt, "generate_random") {
			_ = writeEnvKey(envFile, sk, randomHex(24))
		}
	}
	fmt.Println("✓ Файл .env (0600) и криптографические ключи успешно сгенерированы!")
	return 0
}
