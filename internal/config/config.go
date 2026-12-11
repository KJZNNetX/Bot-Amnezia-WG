// Package config loads .env and exposes application settings matching config.py.
package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// BotVersion is the default application version and can be overridden at build time via -ldflags.
var BotVersion = "3.0.0"

// NodeSpec describes one managed VPN container/server node.
type NodeSpec struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Container string `json:"container"`
	Iface     string `json:"iface"`
	Alias     string `json:"alias"`
	Host      string `json:"host"`
	Port      any    `json:"port"` // nil for local, string port for remote (matches Python JSON)
	User      string `json:"user"`
	AgentURL  string `json:"agent_url"`
	WGCmd     string `json:"wg_cmd,omitempty"`
}

func (n NodeSpec) PortStr() string {
	if s, ok := n.Port.(string); ok && s != "" {
		return s
	}
	return "22"
}

// Config holds all runtime parameters for vpn-control.
type Config struct {
	Version               string
	DeveloperName         string
	DeveloperURL          string
	BaseDir               string
	DataDir               string
	EnvPath               string
	Token                 string
	AdminID               int64
	AdminIDs              []int64
	AdminAPIKey           string
	WebhookSecret         string
	WebhookURL            string
	BackupEncryptionKey   string
	CFVlessUUID           string
	NodeAgentCA           string
	NodeAgentCert         string
	NodeAgentKey          string
	RUHost                string
	RUSSHPorts            string
	RUUser                string
	SEHost                string
	SESSHPort             string
	SEUser                string
	GroupChatID           int64
	DBFile                string
	MetricsFile           string
	PIDFile               string
	LogFile               string
	BackupTime            string
	BillingCheckTime      string
	AnomalyCPUThreshold   int
	AnomalyRAMThreshold   int
	VPNSubnet             string
	UsersPerPage          int
	AllowedSpeeds         map[string]bool
	BillingWarnDays       int
	BillingCriticalDays   int
	ProjectName           string
	DefaultPaymentBank    string
	DefaultPaymentDetails string
	DefaultPaymentAmount  string
	Nodes                 []NodeSpec
}

// LoadDotEnv loads key=value pairs from path into process env without overwriting existing vars.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
	return sc.Err()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// Load loads .env (if present) and constructs Config.
func Load(baseDir string) (*Config, error) {
	if baseDir == "" {
		wd, _ := os.Getwd()
		baseDir = wd
	}
	absBase, err := filepath.Abs(baseDir)
	if err == nil {
		baseDir = absBase
	}
	dataDir := filepath.Join(baseDir, "data")
	_ = os.MkdirAll(dataDir, 0o755)

	envPath := os.Getenv("ENV_PATH")
	if envPath == "" {
		envPath = filepath.Join(baseDir, ".env")
	}
	if _, err := os.Stat(envPath); err != nil {
		if home, herr := os.UserHomeDir(); herr == nil {
			cand := filepath.Join(home, ".env")
			if _, cerr := os.Stat(cand); cerr == nil {
				envPath = cand
			}
		}
	}
	_ = LoadDotEnv(envPath)

	tok := os.Getenv("BOT_TOKEN")
	if tok == "" {
		return nil, fmt.Errorf("КРИТИЧЕСКАЯ ОШИБКА: переменная 'BOT_TOKEN' не найдена в .env")
	}
	admRaw := os.Getenv("ADMIN_ID")
	if admRaw == "" {
		return nil, fmt.Errorf("КРИТИЧЕСКАЯ ОШИБКА: переменная 'ADMIN_ID' не найдена в .env")
	}
	adminID, err := strconv.ParseInt(strings.TrimSpace(admRaw), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("некорректный ADMIN_ID: %w", err)
	}

	var adminIDs []int64
	if rawList := strings.TrimSpace(os.Getenv("ADMIN_IDS")); rawList != "" {
		for _, p := range strings.Split(rawList, ",") {
			p = strings.TrimSpace(p)
			if id, perr := strconv.ParseInt(p, 10, 64); perr == nil && id > 0 {
				adminIDs = append(adminIDs, id)
			}
		}
	}
	if len(adminIDs) == 0 && adminID != 0 {
		adminIDs = []int64{adminID}
	}

	groupID, _ := strconv.ParseInt(strings.TrimSpace(envOr("GROUP_CHAT_ID", "0")), 10, 64)

	c := &Config{
		Version:               BotVersion,
		DeveloperName:         envOr("DEVELOPER_NAME", "KJZNNetX"),
		DeveloperURL:          envOr("DEVELOPER_URL", "https://github.com/KJZNNetX/Bot-Amnezia-WG"),
		BaseDir:               baseDir,
		DataDir:               dataDir,
		EnvPath:               envPath,
		Token:                 tok,
		AdminID:               adminID,
		AdminIDs:              adminIDs,
		AdminAPIKey:           os.Getenv("ADMIN_API_KEY"),
		WebhookSecret:         os.Getenv("WEBHOOK_SECRET"),
		WebhookURL:            os.Getenv("WEBHOOK_URL"),
		BackupEncryptionKey:   os.Getenv("BACKUP_ENCRYPTION_KEY"),
		CFVlessUUID:           os.Getenv("CF_VLESS_UUID"),
		NodeAgentCA:           os.Getenv("NODE_AGENT_CA"),
		NodeAgentCert:         os.Getenv("NODE_AGENT_CERT"),
		NodeAgentKey:          os.Getenv("NODE_AGENT_KEY"),
		RUHost:                os.Getenv("RU_HOST"),
		RUSSHPorts:            envOr("RU_SSH_PORT", "22"),
		RUUser:                envOr("RU_USER", "root"),
		SEHost:                os.Getenv("SE_HOST"),
		SESSHPort:             envOr("SE_SSH_PORT", "22"),
		SEUser:                envOr("SE_USER", "root"),
		GroupChatID:           groupID,
		DBFile:                envOr("DB_FILE", filepath.Join(dataDir, "vpn_bot.db")),
		MetricsFile:           envOr("METRICS_FILE", filepath.Join(dataDir, "metrics.csv")),
		PIDFile:               envOr("PID_FILE", filepath.Join(dataDir, "vpn_bot.pid")),
		LogFile:               envOr("LOG_FILE", filepath.Join(dataDir, "bot.log")),
		BackupTime:            "03:00",
		BillingCheckTime:      "12:00",
		AnomalyCPUThreshold:   90,
		AnomalyRAMThreshold:   85,
		VPNSubnet:             envOr("VPN_SUBNET", "10.8.0.0/16"),
		UsersPerPage:          7,
		AllowedSpeeds:         map[string]bool{"10": true, "30": true, "50": true, "100": true, "max": true, "punish": true},
		BillingWarnDays:       3,
		BillingCriticalDays:   1,
		ProjectName:           envOr("PROJECT_NAME", "KJZNNET"),
		DefaultPaymentBank:    envOr("PAYMENT_BANK", "Т-Банк"),
		DefaultPaymentDetails: envOr("PAYMENT_DETAILS", "Укажите реквизиты в .env (PAYMENT_DETAILS)"),
		DefaultPaymentAmount:  envOr("PAYMENT_AMOUNT", "Укажите сумму в .env (PAYMENT_AMOUNT)"),
	}
	c.Nodes = parseNodesFromEnv(c.SEUser, c.RUHost, c.RUSSHPorts, c.RUUser)
	return c, nil
}

func (c *Config) IsAdmin(uid int64) bool {
	for _, id := range c.AdminIDs {
		if id == uid {
			return true
		}
	}
	return uid == c.AdminID
}

func parseNodesFromEnv(seUser, ruHost, ruPort, ruUser string) []NodeSpec {
	var nodes []NodeSpec
	seen := make(map[string]bool)

	for i := 1; i <= 20; i++ {
		prefix := fmt.Sprintf("NODE_%d", i)
		val := os.Getenv(prefix)
		nameVal := os.Getenv(prefix + "_NAME")
		if val == "" && nameVal == "" {
			continue
		}
		var alias, host, portStr, user, container, iface string
		if val != "" && strings.Contains(val, "|") {
			parts := strings.Split(val, "|")
			for idx := range parts {
				parts[idx] = strings.TrimSpace(parts[idx])
			}
			alias = fmt.Sprintf("Node %d", i)
			if len(parts) > 0 && parts[0] != "" {
				alias = parts[0]
			}
			host = "local"
			if len(parts) > 1 && parts[1] != "" {
				host = parts[1]
			}
			portStr = "22"
			if len(parts) > 2 && parts[2] != "" && parts[2] != "-" && parts[2] != "none" && parts[2] != "local" {
				portStr = parts[2]
			}
			user = "root"
			if len(parts) > 3 && parts[3] != "" && parts[3] != "-" && parts[3] != "none" {
				user = parts[3]
			}
			container = "amnezia-awg2"
			if len(parts) > 4 && parts[4] != "" {
				container = parts[4]
			}
			iface = "awg0"
			if len(parts) > 5 && parts[5] != "" {
				iface = parts[5]
			}
		} else {
			defAlias := val
			if defAlias == "" {
				defAlias = fmt.Sprintf("Node %d", i)
			}
			alias = envOr(prefix+"_NAME", defAlias)
			host = envOr(prefix+"_HOST", "local")
			portStr = envOr(prefix+"_PORT", "22")
			user = envOr(prefix+"_USER", "root")
			container = envOr(prefix+"_CONTAINER", "amnezia-awg2")
			iface = envOr(prefix+"_IFACE", "awg0")
		}

		var portVal any = portStr
		agentURL := strings.TrimRight(strings.TrimSpace(os.Getenv(prefix+"_AGENT")), "/")
		if host == "local" {
			portVal = nil
			agentURL = ""
		}

		key := host + "\x00" + container
		if seen[key] {
			continue
		}
		seen[key] = true

		nodes = append(nodes, NodeSpec{
			ID:        fmt.Sprintf("node_%d", i),
			Name:      container,
			Container: container,
			Iface:     iface,
			Alias:     alias,
			Host:      host,
			Port:      portVal,
			User:      user,
			AgentURL:  agentURL,
		})
	}

	if len(nodes) > 0 {
		return nodes
	}

	c1 := envOr("VPN_CONTAINER_1", "amnezia-awg2")
	c2 := os.Getenv("VPN_CONTAINER_2")
	c3 := os.Getenv("VPN_CONTAINER_3")
	if seUser == "" {
		seUser = "root"
	}
	if ruUser == "" {
		ruUser = "root"
	}

	legacy := []NodeSpec{
		{ID: "node_1", Name: c1, Container: c1, Iface: "awg0", Alias: envOr("VPN_ALIAS_1", "🌐 Primary Node"), Host: "local", Port: nil, User: seUser},
		{ID: "node_2", Name: c2, Container: c2, Iface: "awg0", Alias: os.Getenv("VPN_ALIAS_2"), Host: "local", Port: nil, User: "root"},
		{ID: "node_3", Name: c3, Container: c3, Iface: "awg0", Alias: envOr("VPN_ALIAS_3", "🌐 Remote Node"), Host: ruHost, Port: ruPort, User: ruUser},
	}
	for _, spec := range legacy {
		cname := strings.TrimSpace(spec.Name)
		if cname == "" {
			continue
		}
		key := spec.Host + "\x00" + cname
		if seen[key] {
			continue
		}
		seen[key] = true
		nodes = append(nodes, spec)
	}
	return nodes
}
