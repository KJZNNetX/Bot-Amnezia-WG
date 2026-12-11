package webapp

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestV3PasswordAuth2FASessionsNodesAndVLESS(t *testing.T) {
	env := newTestEnv(t)

	// 1. Setup username + password via API key auth
	reqSetup, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/auth/setup", strings.NewReader(`{"username":"rootadmin","password":"StrongPass!2026"}`))
	reqSetup.Header.Set("X-API-Key", env.cfg.AdminAPIKey)
	reqSetup.Header.Set("Content-Type", "application/json")
	resSetup, err := http.DefaultClient.Do(reqSetup)
	if err != nil || resSetup.StatusCode != 200 {
		t.Fatalf("auth setup failed: err=%v status=%v", err, resSetup)
	}
	_ = resSetup.Body.Close()

	// 2. Login with username + password -> tracked session cookie
	resLogin, err := http.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"rootadmin","password":"StrongPass!2026"}`))
	if err != nil || resLogin.StatusCode != 200 {
		t.Fatalf("password login failed: err=%v status=%v", err, resLogin)
	}
	var sessCookie *http.Cookie
	for _, c := range resLogin.Cookies() {
		if c.Name == SessionCookieName {
			sessCookie = c
		}
	}
	_ = resLogin.Body.Close()
	if sessCookie == nil || !strings.HasPrefix(sessCookie.Value, "sid.") {
		t.Fatalf("expected tracked sid.* cookie, got %+v", sessCookie)
	}

	// 3. Setup & enable TOTP 2FA
	req2FA, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/auth/2fa/setup", nil)
	req2FA.AddCookie(sessCookie)
	res2FA, _ := http.DefaultClient.Do(req2FA)
	var totpSetup struct {
		Secret string `json:"secret"`
		QRB64  string `json:"qr_b64"`
	}
	_ = json.NewDecoder(res2FA.Body).Decode(&totpSetup)
	_ = res2FA.Body.Close()
	if totpSetup.Secret == "" || totpSetup.QRB64 == "" {
		t.Fatalf("2FA setup missing secret/QR: %+v", totpSetup)
	}
	code, ok := computeTOTPCode(totpSetup.Secret, uint64(time.Now().Unix()/30))
	if !ok {
		t.Fatal("computeTOTPCode failed")
	}
	reqEn, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/auth/2fa/enable", strings.NewReader(`{"code":"`+code+`"}`))
	reqEn.AddCookie(sessCookie)
	resEn, _ := http.DefaultClient.Do(reqEn)
	if resEn.StatusCode != 200 {
		t.Fatalf("2FA enable status = %d", resEn.StatusCode)
	}
	_ = resEn.Body.Close()

	// 4. Login without TOTP must return 401 totp_required
	resNoTOTP, _ := http.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"rootadmin","password":"StrongPass!2026"}`))
	if resNoTOTP.StatusCode != 401 {
		t.Fatalf("expected 401 without TOTP, got %d", resNoTOTP.StatusCode)
	}
	_ = resNoTOTP.Body.Close()

	// 5. Login WITH TOTP succeeds
	resWithTOTP, _ := http.Post(env.ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"rootadmin","password":"StrongPass!2026","totp_code":"`+code+`"}`))
	if resWithTOTP.StatusCode != 200 {
		t.Fatalf("expected 200 with TOTP, got %d", resWithTOTP.StatusCode)
	}
	_ = resWithTOTP.Body.Close()

	// 6. Nodes CRUD + VLESS client create/delete
	reqNode, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/nodes", strings.NewReader(`{"id":"edge_nl","alias":"🇳🇱 NL Edge","host":"198.51.100.20","port":"2222","user":"vpn","container":"amnezia-awg2","iface":"awg0"}`))
	reqNode.AddCookie(sessCookie)
	resNode, _ := http.DefaultClient.Do(reqNode)
	if resNode.StatusCode != 200 {
		t.Fatalf("node create status = %d", resNode.StatusCode)
	}
	_ = resNode.Body.Close()

	reqVL, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/xray/client", strings.NewReader(`{"email":"alice@vpn","alias":"Alice VLESS","node_id":"edge_nl","host":"198.51.100.20","port":443,"public_key":"PUBKEY123","sni":"www.google.com","short_id":"abcd"}`))
	reqVL.AddCookie(sessCookie)
	resVL, _ := http.DefaultClient.Do(reqVL)
	var vlResp struct {
		OK       bool   `json:"ok"`
		VLESSURI string `json:"vless_uri"`
		Client   struct {
			UUID string `json:"uuid"`
		} `json:"client"`
	}
	_ = json.NewDecoder(resVL.Body).Decode(&vlResp)
	_ = resVL.Body.Close()
	if !vlResp.OK || !strings.HasPrefix(vlResp.VLESSURI, "vless://") || vlResp.Client.UUID == "" {
		t.Fatalf("VLESS create failed: %+v", vlResp)
	}

	// 7. Native Xray-Core: X25519 keygen, Inbound create, Client create, and public /sub/<token> subscription
	reqKG, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/xray/native/keygen", nil)
	reqKG.AddCookie(sessCookie)
	resKG, _ := http.DefaultClient.Do(reqKG)
	var kgResp struct {
		OK         bool   `json:"ok"`
		PrivateKey string `json:"private_key"`
		PublicKey  string `json:"public_key"`
		ShortID    string `json:"short_id"`
	}
	_ = json.NewDecoder(resKG.Body).Decode(&kgResp)
	_ = resKG.Body.Close()
	if !kgResp.OK || len(kgResp.PrivateKey) < 32 || len(kgResp.PublicKey) < 32 {
		t.Fatalf("X25519 keygen failed: %+v", kgResp)
	}

	reqIB, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/xray/native/inbounds", strings.NewReader(`{"remark":"SE Reality Test","protocol":"vless","port":8448,"network":"tcp","security":"reality","sni":"www.google.com"}`))
	reqIB.AddCookie(sessCookie)
	resIB, _ := http.DefaultClient.Do(reqIB)
	var ibResp struct {
		OK      bool `json:"ok"`
		Inbound struct {
			ID         int64  `json:"id"`
			PrivateKey string `json:"private_key"`
			PublicKey  string `json:"public_key"`
		} `json:"inbound"`
	}
	_ = json.NewDecoder(resIB.Body).Decode(&ibResp)
	_ = resIB.Body.Close()
	if !ibResp.OK || ibResp.Inbound.ID == 0 || ibResp.Inbound.PublicKey == "" {
		t.Fatalf("native inbound create failed: %+v", ibResp)
	}

	reqNC, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/xray/native/clients", strings.NewReader(`{"inbound_id":1,"alias":"Bob Reality","limit_gb":100,"days":30}`))
	reqNC.AddCookie(sessCookie)
	resNC, _ := http.DefaultClient.Do(reqNC)
	var ncResp struct {
		OK       bool   `json:"ok"`
		ShareURI string `json:"share_uri"`
		Client   struct {
			SubToken string `json:"sub_token"`
		} `json:"client"`
	}
	_ = json.NewDecoder(resNC.Body).Decode(&ncResp)
	_ = resNC.Body.Close()
	if !ncResp.OK || !strings.HasPrefix(ncResp.ShareURI, "vless://") || ncResp.Client.SubToken == "" {
		t.Fatalf("native client create failed: %+v", ncResp)
	}

	// Public /sub/<token> without auth must return base64 subscription + Subscription-Userinfo header
	resSub, err := http.Get(env.ts.URL + "/sub/" + ncResp.Client.SubToken)
	if err != nil || resSub.StatusCode != 200 {
		t.Fatalf("public /sub/ failed: err=%v status=%v", err, resSub)
	}
	if !strings.Contains(resSub.Header.Get("Subscription-Userinfo"), "total=") {
		t.Fatalf("missing Subscription-Userinfo header: %q", resSub.Header.Get("Subscription-Userinfo"))
	}
	_ = resSub.Body.Close()
}
