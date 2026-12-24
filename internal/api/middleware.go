package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"wg-panel/internal/config"
	"wg-panel/internal/crypto"
	"wg-panel/internal/store"
)

const (
	sessionCookieName    = "wgp_session"
	sessionTouchInterval = 30 * time.Second
)

func hashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type session struct {
	Token       string
	TokenHash   string
	Username    string
	CreatedAt   time.Time
	LastSeen    time.Time
	LastTouchDB time.Time
	ExpiresAt   time.Time
	IdleTTL     time.Duration
}

// sessionManager caches active login sessions in RAM backed by SQLite (SHA-256 token hashes only),
// so sessions survive browser refreshes and VPS container restarts while expiring cleanly.
type sessionManager struct {
	mu           sync.Mutex
	store        *store.Store
	sessions     map[string]*session // keyed by SHA-256 TokenHash
	lastTOTPStep int64
}

func newSessionManager(st *store.Store) *sessionManager {
	return &sessionManager{
		store:    st,
		sessions: make(map[string]*session),
	}
}

func (m *sessionManager) create(username string, maxTTL, idleTTL time.Duration) (*session, error) {
	if maxTTL <= 0 {
		maxTTL = time.Duration(store.DefaultSessionMaxTTLSec) * time.Second
	}
	if idleTTL < 0 {
		idleTTL = 0
	}
	tok, err := crypto.RandomTokenHex(32)
	if err != nil {
		return nil, err
	}
	tokenHash := hashSessionToken(tok)
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt := now.Add(maxTTL)

	if m.store != nil {
		_ = m.store.PruneExpiredSessions(now.Unix())
		if err := m.store.CreateSession(store.SessionRecord{
			TokenHash:  tokenHash,
			Username:   username,
			CreatedAt:  now.Unix(),
			LastSeen:   now.Unix(),
			ExpiresAt:  expiresAt.Unix(),
			IdleTTLSec: int64(idleTTL.Seconds()),
		}); err != nil {
			return nil, err
		}
	}

	s := &session{
		Token:       tok,
		TokenHash:   tokenHash,
		Username:    username,
		CreatedAt:   now,
		LastSeen:    now,
		LastTouchDB: now,
		ExpiresAt:   expiresAt,
		IdleTTL:     idleTTL,
	}
	m.mu.Lock()
	m.sessions[tokenHash] = s
	m.mu.Unlock()

	cp := *s
	return &cp, nil
}

func (m *sessionManager) get(token string) (*session, bool) {
	if token == "" {
		return nil, false
	}
	tokenHash := hashSessionToken(token)
	now := time.Now().UTC()

	m.mu.Lock()
	s, ok := m.sessions[tokenHash]
	m.mu.Unlock()

	if !ok && m.store != nil {
		rec, err := m.store.GetSession(tokenHash)
		if err != nil {
			return nil, false
		}
		s = &session{
			Token:       token,
			TokenHash:   rec.TokenHash,
			Username:    rec.Username,
			CreatedAt:   time.Unix(rec.CreatedAt, 0).UTC(),
			LastSeen:    time.Unix(rec.LastSeen, 0).UTC(),
			LastTouchDB: time.Unix(rec.LastSeen, 0).UTC(),
			ExpiresAt:   time.Unix(rec.ExpiresAt, 0).UTC(),
			IdleTTL:     time.Duration(rec.IdleTTLSec) * time.Second,
		}
		m.mu.Lock()
		m.sessions[tokenHash] = s
		m.mu.Unlock()
	}

	if s == nil {
		return nil, false
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// Re-check map entry in case it was concurrently deleted/revoked.
	cur, exists := m.sessions[tokenHash]
	if !exists {
		return nil, false
	}
	if !now.Before(cur.ExpiresAt) || (cur.IdleTTL > 0 && now.Sub(cur.LastSeen) > cur.IdleTTL) {
		delete(m.sessions, tokenHash)
		if m.store != nil {
			_ = m.store.DeleteSession(tokenHash)
		}
		return nil, false
	}
	cur.LastSeen = now
	if m.store != nil && now.Sub(cur.LastTouchDB) >= sessionTouchInterval {
		if err := m.store.TouchSession(tokenHash, now.Unix()); err == nil {
			cur.LastTouchDB = now
		}
	}
	cp := *cur
	return &cp, true
}

func (m *sessionManager) delete(token string) {
	if token == "" {
		return
	}
	tokenHash := hashSessionToken(token)
	m.mu.Lock()
	delete(m.sessions, tokenHash)
	m.mu.Unlock()
	if m.store != nil {
		_ = m.store.DeleteSession(tokenHash)
	}
}

func (m *sessionManager) revokeAllExcept(keepTokenHash string) {
	m.mu.Lock()
	for h := range m.sessions {
		if h != keepTokenHash {
			delete(m.sessions, h)
		}
	}
	m.mu.Unlock()
	if m.store != nil {
		_ = m.store.DeleteSessionsExcept(keepTokenHash)
	}
}

func (m *sessionManager) updateIdleTTL(idleTTL time.Duration) {
	if idleTTL < 0 {
		idleTTL = 0
	}
	m.mu.Lock()
	for _, s := range m.sessions {
		s.IdleTTL = idleTTL
	}
	m.mu.Unlock()
	if m.store != nil {
		_ = m.store.UpdateSessionsIdleTTL(int64(idleTTL.Seconds()))
	}
}

func (m *sessionManager) countActive() int {
	now := time.Now().UTC()
	if m.store != nil {
		_ = m.store.PruneExpiredSessions(now.Unix())
		if n, err := m.store.CountActiveSessions(now.Unix()); err == nil {
			return n
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for h, s := range m.sessions {
		if !now.Before(s.ExpiresAt) || (s.IdleTTL > 0 && now.Sub(s.LastSeen) > s.IdleTTL) {
			delete(m.sessions, h)
			continue
		}
		count++
	}
	return count
}

// checkAndMarkTOTPStep prevents replaying the same 6-digit TOTP code within its time step.
func (m *sessionManager) checkAndMarkTOTPStep(step int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if step <= m.lastTOTPStep {
		return false
	}
	m.lastTOTPStep = step
	return true
}

// rateLimiter implements an in-memory sliding-window rate limiter keyed by client IP.
type rateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxHits int
	hits    map[string][]time.Time
}

func newRateLimiter(window time.Duration, maxHits int) *rateLimiter {
	return &rateLimiter{
		window:  window,
		maxHits: maxHits,
		hits:    make(map[string][]time.Time),
	}
}

func (rl *rateLimiter) allow(key string) bool {
	now := time.Now()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	existing := rl.hits[key]
	kept := existing[:0]
	for _, ts := range existing {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= rl.maxHits {
		rl.hits[key] = kept
		return false
	}
	kept = append(kept, now)
	rl.hits[key] = kept
	return true
}

// extractClientIP extracts the remote IP from r.RemoteAddr.
// Proxy headers (X-Forwarded-For / X-Real-IP) are NEVER trusted unless trustProxy is true.
func extractClientIP(r *http.Request, trustProxy bool) net.IP {
	if trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
				return ip
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip
			}
		}
	}

	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	host = strings.Trim(host, "[]")
	return net.ParseIP(host)
}

func accessGuardMiddleware(cfg *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := extractClientIP(r, cfg.TrustProxy)
		if clientIP == nil {
			writeJSONError(w, http.StatusForbidden, "unable to determine client IP")
			return
		}

		// Anti-local-VPS access guard
		if cfg.BlockLocalhost && clientIP.IsLoopback() {
			writeJSONError(w, http.StatusForbidden, "local VPS access is disabled")
			return
		}

		// Optional IP / CIDR allowlist
		if len(cfg.IPAllowlist) > 0 {
			allowed := false
			for _, cidr := range cfg.IPAllowlist {
				if cidr.Contains(clientIP) {
					allowed = true
					break
				}
			}
			if !allowed {
				writeJSONError(w, http.StatusForbidden, "client IP not in allowlist")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func secretPathMiddleware(cfg *config.Config, next http.Handler) http.Handler {
	if cfg.SecretPath == "" {
		return next
	}
	prefix := cfg.SecretPath
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == prefix {
			if cfg.APIOnly {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, prefix+"/", http.StatusTemporaryRedirect)
			return
		}
		if !strings.HasPrefix(p, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = strings.TrimPrefix(p, prefix)
		if r2.URL.Path == "" {
			r2.URL.Path = "/"
		}
		next.ServeHTTP(w, r2)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store, no-cache, must-revalidate")
			h.Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func constantTimeEquals(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
