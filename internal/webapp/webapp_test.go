package webapp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
)

type testEnv struct {
	srv   *Server
	ts    *httptest.Server
	store *db.Store
	cfg   *config.Config
	sent  *[]tgapi.SentRecord
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	tmp := t.TempDir()
	// Symlink or copy real webapp/static from repo root
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(tmp, ".env"), []byte("BOT_TOKEN=secret_must_never_leak\n"), 0o600)

	t.Setenv("BOT_TOKEN", "123456:test_bot_token_for_go_suite")
	t.Setenv("ADMIN_ID", "100001")
	t.Setenv("ADMIN_API_KEY", "test_admin_api_key_super_secret")
	t.Setenv("WEBHOOK_SECRET", "test_webhook_secret_12345")

	cfg, err := config.Load(tmp)
	if err != nil {
		t.Fatal(err)
	}
	cfg.BaseDir = repoRoot
	cfg.DataDir = filepath.Join(tmp, "data")
	cfg.DBFile = filepath.Join(cfg.DataDir, "test_vpn.db")

	store, err := db.Open(cfg.DBFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	eng := vpn.NewEngine(cfg, store)
	eng.MockVPNStats = func() []vpn.PeerStat { return []vpn.PeerStat{} }

	var sent []tgapi.SentRecord
	bot := tgapi.New(cfg.Token)
	bot.MockHook = func(rec tgapi.SentRecord) error {
		sent = append(sent, rec)
		return nil
	}

	srv := NewServer(cfg, store, eng, bot)
	srv.StaticDir = filepath.Join(repoRoot, "webapp", "static")
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	return &testEnv{srv: srv, ts: ts, store: store, cfg: cfg, sent: &sent}
}

func makeSignedInitData(botToken string, userID int64, username, firstName string) string {
	userJSON, _ := json.Marshal(map[string]any{
		"id":         userID,
		"username":   username,
		"first_name": firstName,
	})
	params := map[string]string{
		"auth_date": strconv.FormatInt(time.Now().Unix(), 10),
		"user":      string(userJSON),
	}
	var keys []string
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, k+"="+params[k])
	}
	secMac := hmac.New(sha256.New, []byte("WebAppData"))
	secMac.Write([]byte(botToken))
	calcMac := hmac.New(sha256.New, secMac.Sum(nil))
	calcMac.Write([]byte(strings.Join(pairs, "\n")))
	params["hash"] = hex.EncodeToString(calcMac.Sum(nil))

	vals := url.Values{}
	for k, v := range params {
		vals.Set(k, v)
	}
	return vals.Encode()
}

func TestPathTraversalBlockedAndSecurityHeaders(t *testing.T) {
	env := newTestEnv(t)

	for _, p := range []string{"/%2e%2e/%2e%2e/.env", "/../../.env", "/%2e%2e/.env"} {
		resp, err := http.Get(env.ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if strings.Contains(string(raw), "BOT_TOKEN") {
			t.Fatalf("path traversal leaked .env on %s", p)
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("expected text/html fallback on %s, got %q", p, resp.Header.Get("Content-Type"))
		}
	}

	resp, err := http.Get(env.ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET / status = %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing X-Content-Type-Options: nosniff")
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Error("missing Referrer-Policy")
	}
	if resp.Header.Get("Permissions-Policy") != "camera=(), microphone=(), geolocation=()" {
		t.Error("missing Permissions-Policy")
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "frame-ancestors 'self' https://t.me https://web.telegram.org", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP missing %q: %s", want, csp)
		}
	}
}

func TestAPI404AndWebhookFailClosed(t *testing.T) {
	env := newTestEnv(t)

	r404, err := http.Get(env.ts.URL + "/api/nonexistent_route")
	if err != nil {
		t.Fatal(err)
	}
	defer r404.Body.Close()
	if r404.StatusCode != 404 {
		t.Fatalf("expected 404, got %d", r404.StatusCode)
	}
	var m404 map[string]any
	_ = json.NewDecoder(r404.Body).Decode(&m404)
	if m404["detail"] != "Not Found" {
		t.Fatalf("unexpected 404 body: %v", m404)
	}

	// Webhook without header -> 403
	rNoHdr, _ := http.Post(env.ts.URL+"/webhook/telegram", "application/json", strings.NewReader(`{"update_id":1}`))
	if rNoHdr.StatusCode != 403 {
		t.Fatalf("expected 403 without secret header, got %d", rNoHdr.StatusCode)
	}
	_ = rNoHdr.Body.Close()

	// Webhook with valid secret -> 200
	reqOK, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/webhook/telegram", strings.NewReader(`{"update_id":1}`))
	reqOK.Header.Set("X-Telegram-Bot-Api-Secret-Token", "test_webhook_secret_12345")
	rOK, _ := http.DefaultClient.Do(reqOK)
	if rOK.StatusCode != 200 {
		t.Fatalf("expected 200 with valid webhook secret, got %d", rOK.StatusCode)
	}
	_ = rOK.Body.Close()

	// Fail-closed when WEBHOOK_SECRET is empty
	t.Setenv("WEBHOOK_SECRET", "")
	rEmpty, _ := http.Post(env.ts.URL+"/webhook/telegram", "application/json", strings.NewReader(`{"update_id":1}`))
	if rEmpty.StatusCode != 403 {
		t.Fatalf("expected fail-closed 403 when WEBHOOK_SECRET is empty, got %d", rEmpty.StatusCode)
	}
	_ = rEmpty.Body.Close()
}

func TestAuthSessionCookieRateLimitAndQueryKeyRejected(t *testing.T) {
	env := newTestEnv(t)

	// Query-string api_key must be rejected (401)
	rQuery, _ := http.Get(env.ts.URL + "/api/settings?api_key=" + env.cfg.AdminAPIKey)
	if rQuery.StatusCode != 401 {
		t.Fatalf("expected 401 on query api_key, got %d", rQuery.StatusCode)
	}
	_ = rQuery.Body.Close()

	// Session login & logout flow
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{Jar: jar}

	rLogin, err := cli.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"api_key":"`+env.cfg.AdminAPIKey+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	setCookie := strings.Join(rLogin.Header.Values("Set-Cookie"), "; ")
	_ = rLogin.Body.Close()
	if rLogin.StatusCode != 200 || !strings.Contains(setCookie, "vpn_session=") || !strings.Contains(setCookie, "HttpOnly") {
		t.Fatalf("login failed: status=%d cookie=%q", rLogin.StatusCode, setCookie)
	}

	rSet, _ := cli.Get(env.ts.URL + "/api/settings")
	if rSet.StatusCode != 200 {
		t.Fatalf("authenticated /api/settings status = %d", rSet.StatusCode)
	}
	_ = rSet.Body.Close()

	rOut, _ := cli.Post(env.ts.URL+"/api/auth/logout", "application/json", nil)
	_ = rOut.Body.Close()
	rAfter, _ := cli.Get(env.ts.URL + "/api/settings")
	if rAfter.StatusCode != 401 {
		t.Fatalf("expected 401 after logout, got %d", rAfter.StatusCode)
	}
	_ = rAfter.Body.Close()

	// Brute-force lockout after 5 failures -> 429
	env.srv.Limiter.Reset()
	for i := 0; i < 5; i++ {
		rb, _ := http.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"api_key":"wrong"}`))
		if rb.StatusCode != 401 {
			t.Fatalf("attempt %d: expected 401, got %d", i, rb.StatusCode)
		}
		_ = rb.Body.Close()
	}
	rLocked, _ := http.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"api_key":"`+env.cfg.AdminAPIKey+`"}`))
	if rLocked.StatusCode != 429 {
		t.Fatalf("expected 429 lockout, got %d", rLocked.StatusCode)
	}
	_ = rLocked.Body.Close()
}

func TestSettingsValidationCSVInjectionWebhookHTTPSAndIPValidation(t *testing.T) {
	env := newTestEnv(t)
	doAdmin := func(method, path, body string) *http.Response {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, env.ts.URL+path, rdr)
		req.Header.Set("X-API-Key", env.cfg.AdminAPIKey)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Non-https webhook setup rejected
	rWH := doAdmin(http.MethodPost, "/api/webhook/setup", `{"url":"http://insecure.example.com"}`)
	if rWH.StatusCode != 400 {
		t.Fatalf("expected 400 on http webhook, got %d", rWH.StatusCode)
	}
	_ = rWH.Body.Close()

	// Unknown setting key & out-of-range int rejected
	rUnk := doAdmin(http.MethodPost, "/api/settings", `{"evil_key":"123"}`)
	if rUnk.StatusCode != 400 {
		t.Fatalf("expected 400 on unknown key, got %d", rUnk.StatusCode)
	}
	_ = rUnk.Body.Close()

	rRng := doAdmin(http.MethodPost, "/api/settings", `{"anomaly_cpu_threshold":999}`)
	if rRng.StatusCode != 400 {
		t.Fatalf("expected 400 on out-of-range int, got %d", rRng.StatusCode)
	}
	_ = rRng.Body.Close()

	rSetOK := doAdmin(http.MethodPost, "/api/settings", `{"anomaly_cpu_threshold":88,"payment_bank":"Т-Банк"}`)
	if rSetOK.StatusCode != 200 {
		t.Fatalf("expected 200 on valid settings, got %d", rSetOK.StatusCode)
	}
	_ = rSetOK.Body.Close()

	// CSV formula injection neutralized
	_, _ = env.store.UpdateUserField("10.8.0.250", "alias", "=cmd|'/C calc'!A0")
	rCSV := doAdmin(http.MethodGet, "/api/export/csv", "")
	csvBytes, _ := io.ReadAll(rCSV.Body)
	_ = rCSV.Body.Close()
	if !strings.Contains(string(csvBytes), "'=cmd|'/C calc'!A0") {
		t.Fatalf("CSV formula injection not neutralized: %s", string(csvBytes))
	}

	// IP validation on /api/user/{ip}/*
	if r := doAdmin(http.MethodGet, "/api/user/999.999.999.999/config", ""); r.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", r.StatusCode)
	}
	if r := doAdmin(http.MethodPost, "/api/user/192.168.1.10/config/regenerate", ""); r.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", r.StatusCode)
	}
	if r := doAdmin(http.MethodPost, "/api/user/192.168.1.10/speed", `{"speed":"50"}`); r.StatusCode != 400 {
		t.Fatalf("expected 400, got %d", r.StatusCode)
	}

	// Server tag isolation
	if got := vpn.ServerTag("🇩🇪 DE Server (Main)", nil); got != "DE" {
		t.Errorf("ServerTag DE = %q", got)
	}
	if got := vpn.ServerTag("🇳🇱 NL Exit-Node", nil); got != "NL" {
		t.Errorf("ServerTag NL = %q", got)
	}
	if got := vpn.ServerTag("🇫🇮 FI Gateway", nil); got != "FI" {
		t.Errorf("ServerTag FI = %q", got)
	}
	if got := vpn.ServerTag("🇺🇸 US Server", nil); got != "US" {
		t.Errorf("ServerTag US = %q", got)
	}
}

func TestClientMiniAppIDORReceiptMagicBytesAndCRMTickets(t *testing.T) {
	env := newTestEnv(t)

	// /client HTML & /static/theme.css
	rc, _ := http.Get(env.ts.URL + "/client")
	rcBody, _ := io.ReadAll(rc.Body)
	_ = rc.Body.Close()
	if rc.StatusCode != 200 || !strings.Contains(string(rcBody), "Личный кабинет") {
		t.Fatalf("/client failed: status=%d", rc.StatusCode)
	}

	// dev_mode rejected
	reqDev, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/client/profile", nil)
	reqDev.Header.Set("X-Telegram-Init-Data", "dev_mode")
	rDev, _ := http.DefaultClient.Do(reqDev)
	if rDev.StatusCode != 401 {
		t.Fatalf("expected 401 on dev_mode, got %d", rDev.StatusCode)
	}
	_ = rDev.Body.Close()

	// Valid signed client initData
	env.srv.Limiter.Reset()
	signed := makeSignedInitData(env.cfg.Token, 999888777, "clientuser", "Client")
	reqProf, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/client/profile", nil)
	reqProf.Header.Set("X-Telegram-Init-Data", signed)
	rProf, _ := http.DefaultClient.Do(reqProf)
	if rProf.StatusCode != 200 {
		t.Fatalf("/api/client/profile status = %d", rProf.StatusCode)
	}
	_ = rProf.Body.Close()

	// IDOR on foreign VPN IP -> 403
	reqIDOR, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/client/device/rename", strings.NewReader(`{"ip":"10.8.1.99","alias":"Hack"}`))
	reqIDOR.Header.Set("X-Telegram-Init-Data", signed)
	reqIDOR.Header.Set("Content-Type", "application/json")
	rIDOR, _ := http.DefaultClient.Do(reqIDOR)
	if rIDOR.StatusCode != 403 {
		t.Fatalf("expected 403 on IDOR rename, got %d", rIDOR.StatusCode)
	}
	_ = rIDOR.Body.Close()

	// Non-admin client accessing /api/settings -> 403
	reqAdm, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/settings", nil)
	reqAdm.Header.Set("X-Telegram-Init-Data", signed)
	rAdm, _ := http.DefaultClient.Do(reqAdm)
	if rAdm.StatusCode != 403 {
		t.Fatalf("expected 403 on client accessing admin API, got %d", rAdm.StatusCode)
	}
	_ = rAdm.Body.Close()

	// Receipt upload rejects spoofed magic bytes (<script> with image/png)
	env.srv.Limiter.Reset()
	uid := int64(888777666)
	_, _ = env.store.UpdateUserField("10.8.0.242", "tg_user_id", uid)
	signed2 := makeSignedInitData(env.cfg.Token, uid, "payer", "Payer")

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="file"; filename="fake.png"`)
	h.Set("Content-Type", "image/png")
	part, _ := mw.CreatePart(h)
	_, _ = part.Write([]byte("<script>alert(1)</script>"))
	_ = mw.Close()

	reqRec, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/client/receipt", &mpBuf)
	reqRec.Header.Set("X-Telegram-Init-Data", signed2)
	reqRec.Header.Set("Content-Type", mw.FormDataContentType())
	rRec, _ := http.DefaultClient.Do(reqRec)
	if rRec.StatusCode != 400 {
		t.Fatalf("expected 400 on spoofed receipt magic bytes, got %d", rRec.StatusCode)
	}
	_ = rRec.Body.Close()

	// CRM: Lifetime user in /api/users + Audit AUTH filter + Ticket reply HTML escaping
	_, _ = env.store.UpdateUserField("10.8.0.241", "alias", "Lifetime User")
	_, _ = env.store.UpdateUserField("10.8.0.241", "paid_until", "2099-12-31 23:59:59")
	reqUsers, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/users", nil)
	reqUsers.Header.Set("X-API-Key", env.cfg.AdminAPIKey)
	rUsers, _ := http.DefaultClient.Do(reqUsers)
	var uList []map[string]any
	_ = json.NewDecoder(rUsers.Body).Decode(&uList)
	_ = rUsers.Body.Close()
	foundLife := false
	for _, item := range uList {
		if item["ip"] == "10.8.0.241" && strings.Contains(fmt.Sprint(item["paid_display"]), "Бессрочно") {
			foundLife = true
		}
	}
	if !foundLife {
		t.Fatalf("lifetime user not found or missing Бессрочно in /api/users: %v", uList)
	}

	tid, err := env.store.CreateTicket(987654321, "XSS Tester", "Help me")
	if err != nil {
		t.Fatal(err)
	}
	*env.sent = nil
	reqRep, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/api/ticket/%d/reply", env.ts.URL, tid), strings.NewReader(`{"text":"<script>alert(1)</script> & ok"}`))
	reqRep.Header.Set("X-API-Key", env.cfg.AdminAPIKey)
	reqRep.Header.Set("Content-Type", "application/json")
	rRep, _ := http.DefaultClient.Do(reqRep)
	if rRep.StatusCode != 200 {
		t.Fatalf("ticket reply status = %d", rRep.StatusCode)
	}
	_ = rRep.Body.Close()
	if len(*env.sent) != 1 || !strings.Contains((*env.sent)[0].Text, "&lt;script&gt;alert(1)&lt;/script&gt; &amp; ok") {
		t.Fatalf("ticket reply HTML was not escaped: %+v", *env.sent)
	}

	// QoS node resolution & dangerous iface check
	nodes := []config.NodeSpec{
		{Alias: "🇩🇪 DE Server 1", Host: "local", Name: "amnezia-awg2", Iface: "awg0"},
		{Alias: "🇳🇱 NL Gateway", Host: "10.0.0.2", Port: "2222", User: "vpn_remote", Name: "amnezia-awg2", Iface: "awg0"},
	}
	resNode := vpn.ResolveTargetNode(nodes, "🇳🇱 NL Gateway")
	if resNode == nil || resNode.Alias != "🇳🇱 NL Gateway" {
		t.Fatalf("expected NL Gateway, got %+v", resNode)
	}
	if vpn.ResolveTargetNode(nodes, "US") != nil {
		t.Fatal("ResolveTargetNode must not fall back to first node on unknown server when multiple nodes exist")
	}
	env.cfg.Nodes = []config.NodeSpec{{Alias: "Node 1", Host: "local", Name: "c", Iface: "awg0;id"}}
	if env.srv.VPN.ApplyLimit("10.8.0.50", "50", "Node 1") {
		t.Fatal("ApplyLimit must reject dangerous interface name")
	}
}

func TestHealthGzipAndSSEEvents(t *testing.T) {
	env := newTestEnv(t)

	// 1. /health without auth
	resH, err := http.Get(env.ts.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resH.Body.Close()
	if resH.StatusCode != 200 {
		t.Fatalf("/health status = %d", resH.StatusCode)
	}

	// 1b. Gzip compression on index.html
	reqGZ, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/", nil)
	reqGZ.Header.Set("Accept-Encoding", "gzip")
	resGZ, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(reqGZ)
	if err != nil {
		t.Fatal(err)
	}
	defer resGZ.Body.Close()
	if resGZ.StatusCode != 200 || resGZ.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected 200 gzip on /, got status=%d encoding=%q", resGZ.StatusCode, resGZ.Header.Get("Content-Encoding"))
	}

	// 2. /api/events requires auth
	rUnauth, _ := http.Get(env.ts.URL + "/api/events")
	if rUnauth.StatusCode != 401 {
		t.Fatalf("/api/events without auth status = %d, want 401", rUnauth.StatusCode)
	}
	_ = rUnauth.Body.Close()

	// 3. /api/events streams initial snapshot event with X-API-Key
	reqSSE, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/events", nil)
	reqSSE.Header.Set("X-API-Key", env.cfg.AdminAPIKey)
	resSSE, err := http.DefaultClient.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	defer resSSE.Body.Close()
	if resSSE.StatusCode != 200 || !strings.HasPrefix(resSSE.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE response: status=%d ct=%q", resSSE.StatusCode, resSSE.Header.Get("Content-Type"))
	}
	buf := make([]byte, 512)
	n, _ := resSSE.Body.Read(buf)
	chunk := string(buf[:n])
	if !strings.Contains(chunk, "event: snapshot") || !strings.Contains(chunk, `"online_users"`) {
		t.Fatalf("unexpected SSE chunk: %q", chunk)
	}
	env.srv.CloseSSE()
}
