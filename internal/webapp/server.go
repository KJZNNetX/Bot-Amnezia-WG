package webapp

import (
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/config"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/db"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/tgapi"
	"github.com/KJZNNetX/Bot-Amnezia-WG/internal/vpn"
	staticfs "github.com/KJZNNetX/Bot-Amnezia-WG/webapp"
)

const cspHeaderValue = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline' https://telegram.org; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"connect-src 'self'; " +
	"frame-ancestors 'self' https://t.me https://web.telegram.org; " +
	"object-src 'none'; " +
	"base-uri 'self'; " +
	"form-action 'self'"

// Server hosts the CRM Admin WebApp, Client Mini App, static assets, and Telegram Webhook.
type Server struct {
	Cfg       *config.Config
	Store     *db.Store
	VPN       *vpn.Engine
	Bot       *tgapi.Client
	Limiter   *RateLimiter
	StaticDir string

	cooldownMu sync.Mutex
	cooldownTS map[string]time.Time
	activeSSE  int32
	shutdownCh chan struct{}
	closeOnce  sync.Once
}

func NewServer(cfg *config.Config, store *db.Store, eng *vpn.Engine, bot *tgapi.Client) *Server {
	staticDir := filepath.Join(cfg.BaseDir, "webapp", "static")
	return &Server{
		Cfg:        cfg,
		Store:      store,
		VPN:        eng,
		Bot:        bot,
		Limiter:    NewRateLimiter(),
		StaticDir:  staticDir,
		cooldownTS: make(map[string]time.Time),
		shutdownCh: make(chan struct{}),
	}
}

// CloseSSE gracefully closes any active SSE streams during server shutdown.
func (s *Server) CloseSSE() {
	s.closeOnce.Do(func() {
		close(s.shutdownCh)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(`{"detail":"internal marshal error"}`)
		code = 500
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(raw)
}

func writeDetailError(w http.ResponseWriter, code int, detail string) {
	writeJSON(w, code, map[string]any{"detail": detail})
}

func applySecurityHeaders(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.Header().Set("Content-Security-Policy", cspHeaderValue)
	if IsHTTPSRequest(r) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	allowed := map[string]bool{
		"https://t.me":             true,
		"https://web.telegram.org": true,
		"http://127.0.0.1:8080":    true,
		"http://localhost:8080":    true,
	}
	if wh := strings.TrimRight(os.Getenv("WEBHOOK_URL"), "/"); wh != "" {
		allowed[wh] = true
	}
	if allowed[origin] {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Telegram-Init-Data")
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	compressing bool
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) Flush() {
	if g.compressing && g.gz != nil {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	ct := strings.ToLower(g.Header().Get("Content-Type"))
	isCompressible := ct == "" ||
		strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "image/svg+xml")
	if code == http.StatusNoContent || code == http.StatusNotModified || g.Header().Get("Content-Encoding") != "" || !isCompressible {
		g.ResponseWriter.WriteHeader(code)
		return
	}
	g.compressing = true
	g.Header().Del("Content-Length")
	g.Header().Set("Content-Encoding", "gzip")
	g.Header().Add("Vary", "Accept-Encoding")
	g.gz = gzipWriterPool.Get().(*gzip.Writer)
	g.gz.Reset(g.ResponseWriter)
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if g.compressing && g.gz != nil {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipResponseWriter) Close() {
	if g.compressing && g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipWriterPool.Put(g.gz)
		g.gz = nil
	}
}

// ServeHTTP intercepts raw paths before http.ServeMux path-cleaning redirects so path traversal is strictly neutralized.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	applySecurityHeaders(w, r)
	if s.applyCORS(w, r) {
		return
	}

	rawPath := r.URL.EscapedPath()
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		decodedPath = r.URL.Path
	}

	if decodedPath == "/health" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": s.Cfg.Version})
		return
	}

	if strings.HasPrefix(decodedPath, "/sub/") && r.Method == http.MethodGet {
		s.handlePublicSubscription(w, strings.TrimPrefix(decodedPath, "/sub/"))
		return
	}

	// Enable gzip compression for non-SSE, non-binary endpoints when client supports it.
	if r.Method != http.MethodHead &&
		decodedPath != "/api/events" &&
		!strings.HasPrefix(decodedPath, "/api/export/backup") &&
		strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		gzw := &gzipResponseWriter{ResponseWriter: w}
		defer gzw.Close()
		w = gzw
	}

	if strings.HasPrefix(decodedPath, "/api/") || decodedPath == "/api" {
		ip := GetClientIP(r)
		if !s.Limiter.CheckAPIRateLimit(ip) {
			writeDetailError(w, 429, "Превышен лимит запросов. Повторите позже.")
			return
		}
		s.routeAPI(w, r, decodedPath)
		return
	}

	if decodedPath == "/webhook/telegram" && r.Method == http.MethodPost {
		s.handleTelegramWebhook(w, r)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeDetailError(w, 405, "Method Not Allowed")
		return
	}

	switch decodedPath {
	case "/", "":
		s.serveNoCacheHTML(w, r, "index.html")
		return
	case "/client":
		s.serveNoCacheHTML(w, r, "client.html")
		return
	}

	// Reject any traversal attempt ("..") by serving the SPA shell (text/html), matching FastAPI catch_all behavior.
	for _, seg := range strings.Split(decodedPath, "/") {
		if seg == ".." || strings.Contains(seg, `\`) {
			s.serveNoCacheHTML(w, r, "index.html")
			return
		}
	}

	rel := strings.TrimPrefix(decodedPath, "/")
	rel = strings.TrimPrefix(rel, "static/")
	baseAbs, err := filepath.Abs(s.StaticDir)
	if err != nil {
		s.serveNoCacheHTML(w, r, "index.html")
		return
	}
	candAbs, err := filepath.Abs(filepath.Join(baseAbs, filepath.FromSlash(rel)))
	if err == nil && strings.HasPrefix(candAbs, baseAbs+string(os.PathSeparator)) {
		if st, serr := os.Stat(candAbs); serr == nil && !st.IsDir() {
			if raw, rerr := os.ReadFile(candAbs); rerr == nil {
				sum := sha1.Sum(raw)
				w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
				http.ServeContent(w, r, filepath.Base(candAbs), st.ModTime(), bytes.NewReader(raw))
				return
			}
		}
	}
	if cleanRel := path.Clean(rel); !strings.HasPrefix(cleanRel, "..") && cleanRel != "." {
		if embData, eerr := fs.ReadFile(staticfs.FS, path.Join("static", cleanRel)); eerr == nil {
			if ct := mime.TypeByExtension(path.Ext(cleanRel)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(200)
			if r.Method != http.MethodHead {
				_, _ = w.Write(embData)
			}
			return
		}
	}
	s.serveNoCacheHTML(w, r, "index.html")
}

func (s *Server) readStaticAsset(rel string) ([]byte, error) {
	fp := filepath.Join(s.StaticDir, filepath.FromSlash(rel))
	if data, err := os.ReadFile(fp); err == nil {
		return data, nil
	}
	return fs.ReadFile(staticfs.FS, path.Join("static", rel))
}

func (s *Server) serveNoCacheHTML(w http.ResponseWriter, r *http.Request, name string) {
	data, err := s.readStaticAsset(name)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<!doctype html><html><body>WebApp</body></html>"))
		return
	}
	modTime := time.Unix(1700000000, 0)
	if st, serr := os.Stat(filepath.Join(s.StaticDir, name)); serr == nil {
		modTime = st.ModTime()
	}
	sum := sha1.Sum(data)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:])+`"`)
	http.ServeContent(w, r, name, modTime, bytes.NewReader(data))
}

func (s *Server) handleTelegramWebhook(w http.ResponseWriter, r *http.Request) {
	secret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
	if secret == "" {
		writeDetailError(w, 403, "Webhook secret not configured")
		return
	}
	got := r.Header.Get("X-Telegram-Bot-Api-Secret-Token")
	if subtle.ConstantTimeCompare([]byte(got), []byte(secret)) != 1 {
		writeDetailError(w, 403, "Forbidden")
		return
	}
	var upd tgapi.Update
	if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "Webhook processing error"})
		return
	}
	if s.Bot != nil {
		s.Bot.ProcessUpdate(upd)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
