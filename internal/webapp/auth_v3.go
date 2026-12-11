package webapp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
)

const pbkdf2Iterations = 100000

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only Go stdlib (zero extra dependencies).
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockBuf [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(blockBuf[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// HashPassword hashes a plaintext password with a 16-byte random salt and PBKDF2-HMAC-SHA256.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

// VerifyPassword verifies a plaintext password against a PBKDF2-HMAC-SHA256 hash in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10000 || iter > 2000000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) != 32 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, 32)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// GenerateTOTPSecret creates a random 160-bit base32 secret compatible with Google Authenticator / Authy.
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func computeTOTPCode(secret string, counter uint64) (string, bool) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(key) == 0 {
		return "", false
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binCode%1000000), true
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code with +-30s clock-skew tolerance.
func VerifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	step := uint64(now.Unix() / 30)
	for _, delta := range []int64{-1, 0, 1} {
		if delta < 0 && step == 0 {
			continue
		}
		want, ok := computeTOTPCode(secret, uint64(int64(step)+delta))
		if ok && subtle.ConstantTimeCompare([]byte(code), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

// BuildOTPAuthURI builds a standard otpauth://totp/... URI for authenticator apps.
func BuildOTPAuthURI(issuer, account, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), url.QueryEscape(secret), url.QueryEscape(issuer))
}

func newRandomSessionID() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) issueTrackedSession(w http.ResponseWriter, r *http.Request, adminID int64, username string) string {
	sid := newRandomSessionID()
	now := time.Now().Unix()
	if s.Store != nil {
		ua := r.Header.Get("User-Agent")
		if len(ua) > 160 {
			ua = ua[:160]
		}
		_ = s.Store.CreateAdminSession(db.AdminSession{
			ID:        sid,
			AdminID:   adminID,
			Username:  username,
			IP:        GetClientIP(r),
			UserAgent: ua,
			CreatedAt: now,
			ExpiresAt: now + SessionTTLSeconds,
			LastSeen:  now,
		})
	}
	// Encode signed cookie: sid.<sid>.<admin_id>.<exp>.<sig>
	base := fmt.Sprintf("sid.%s.%d.%d", sid, adminID, now+SessionTTLSeconds)
	mac := hmac.New(sha256.New, s.sessionSecret())
	mac.Write([]byte(base))
	tok := base + "." + hex.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    tok,
		Path:     "/",
		MaxAge:   SessionTTLSeconds,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   IsHTTPSRequest(r),
	})
	return sid
}

func (s *Server) verifyTrackedSessionCookie(tok string) (int64, string, string, bool) {
	if !strings.HasPrefix(tok, "sid.") {
		return 0, "", "", false
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 5 {
		return 0, "", "", false
	}
	sid := parts[1]
	aid, err1 := strconv.ParseInt(parts[2], 10, 64)
	exp, err2 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || time.Now().Unix() > exp {
		return 0, "", "", false
	}
	base := fmt.Sprintf("sid.%s.%d.%d", sid, aid, exp)
	mac := hmac.New(sha256.New, s.sessionSecret())
	mac.Write([]byte(base))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[4]), []byte(wantSig)) != 1 {
		return 0, "", "", false
	}
	if s.Store != nil {
		sess, err := s.Store.GetAdminSession(sid)
		if err != nil || sess == nil {
			return 0, "", "", false
		}
		s.Store.TouchAdminSession(sid)
		return sess.AdminID, sess.Username, sid, true
	}
	return aid, "Admin", sid, true
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	// Require existing admin authentication unless no admin password AND no API key is configured.
	adm := s.TryGetAuthenticatedAdmin(r)
	if adm == nil && (s.Store.CountAdminAccounts() > 0 || s.Cfg.AdminAPIKey != "") {
		writeDetailError(w, 401, "Требуется авторизация администратора")
		return
	}
	var payload struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	u := strings.TrimSpace(payload.Username)
	p := payload.Password
	if len(u) < 3 || len(u) > 32 || len(p) < 8 || len(p) > 128 {
		writeDetailError(w, 422, "Логин: 3–32 символа, пароль: от 8 символов")
		return
	}
	hash, err := HashPassword(p)
	if err != nil {
		writeDetailError(w, 500, "Failed to hash password")
		return
	}
	if err := s.Store.UpsertAdminAccount(u, hash); err != nil {
		writeDetailError(w, 500, "Failed to save admin account")
		return
	}
	aid := s.Cfg.AdminID
	if adm != nil {
		aid = adm.ID
	}
	det := "username=" + u
	s.Store.LogAudit("ADMIN_ACCOUNT_SETUP", nil, &det, &aid)
	writeJSON(w, 200, map[string]any{"ok": true, "username": u})
}

func (s *Server) handleAuthSessionsList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListAdminSessions()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	curSID := ""
	if c, err := r.Cookie(SessionCookieName); err == nil {
		if _, _, sid, ok := s.verifyTrackedSessionCookie(c.Value); ok {
			curSID = sid
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "sessions": list, "current_session_id": curSID})
}

func (s *Server) handleAuthSessionsRevokeAll(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	curSID := ""
	if c, err := r.Cookie(SessionCookieName); err == nil {
		if _, _, sid, ok := s.verifyTrackedSessionCookie(c.Value); ok {
			curSID = sid
		}
	}
	_ = s.Store.DeleteAllAdminSessions(curSID)
	det := "revoked_others=true"
	s.Store.LogAudit("SESSIONS_REVOKE_ALL", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleAuthSessionDelete(w http.ResponseWriter, sid string, adm *AdminPrincipal) {
	_ = s.Store.DeleteAdminSession(sid)
	det := "sid=" + sid
	s.Store.LogAudit("SESSION_REVOKE", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handle2FASetup(w http.ResponseWriter, _ *http.Request) {
	acc, err := s.Store.GetFirstAdminAccount()
	if err != nil || acc == nil {
		writeDetailError(w, 400, "Сначала задайте логин и пароль администратора")
		return
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	if err := s.Store.UpdateAdminTOTP(acc.Username, secret, false); err != nil {
		writeDetailError(w, 500, err.Error())
		return
	}
	uri := BuildOTPAuthURI(s.Cfg.ProjectName, acc.Username, secret)
	png, _ := qrcode.Encode(uri, qrcode.Medium, 220)
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"secret":   secret,
		"uri":      uri,
		"qr_b64":   base64.StdEncoding.EncodeToString(png),
		"username": acc.Username,
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request, adm *AdminPrincipal) {
	var body struct {
		Code string `json:"code"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeDetailError(w, 422, "Invalid payload")
		return
	}
	acc, err := s.Store.GetFirstAdminAccount()
	if err != nil || acc == nil || acc.TOTPSecret == "" {
		writeDetailError(w, 400, "Сначала запустите настройку 2FA")
		return
	}
	if !VerifyTOTP(acc.TOTPSecret, body.Code, time.Now()) {
		writeDetailError(w, 400, "Неверный 6-значный код 2FA")
		return
	}
	_ = s.Store.UpdateAdminTOTP(acc.Username, acc.TOTPSecret, true)
	det := "username=" + acc.Username
	s.Store.LogAudit("2FA_ENABLED", nil, &det, &adm.ID)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, _ *http.Request, adm *AdminPrincipal) {
	acc, err := s.Store.GetFirstAdminAccount()
	if err == nil && acc != nil {
		_ = s.Store.UpdateAdminTOTP(acc.Username, "", false)
		det := "username=" + acc.Username
		s.Store.LogAudit("2FA_DISABLED", nil, &det, &adm.ID)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
