package api

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"wg-panel/internal/config"
	"wg-panel/internal/crypto"
)

const (
	sessionCookieName = "wgp_session"
	sessionIdleTTL    = 4 * time.Hour
	sessionMaxTTL     = 12 * time.Hour
)

type session struct {
	Token     string
	Username  string
	CreatedAt time.Time
	LastSeen  time.Time
}

// sessionManager stores all active login sessions strictly in volatile RAM.
// Restarting the VPS process invalidates every session automatically.
type sessionManager struct {
	mu           sync.Mutex
	sessions     map[string]*session
	lastTOTPStep int64
}

func newSessionManager() *sessionManager {
	return &sessionManager{
		sessions: make(map[string]*session),
	}
}

func (m *sessionManager) create(username string) (*session, error) {
	tok, err := crypto.RandomTokenHex(32)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	s := &session{
		Token:     tok,
		Username:  username,
		CreatedAt: now,
		LastSeen:  now,
	}
	m.mu.Lock()
	m.sessions[tok] = s
	m.mu.Unlock()
	return s, nil
}

func (m *sessionManager) get(token string) (*session, bool) {
	if token == "" {
		return nil, false
	}
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[token]
	if !ok {
		return nil, false
	}
	if now.Sub(s.LastSeen) > sessionIdleTTL || now.Sub(s.CreatedAt) > sessionMaxTTL {
		delete(m.sessions, token)
		return nil, false
	}
	s.LastSeen = now
	return s, true
}

func (m *sessionManager) delete(token string) {
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

func (m *sessionManager) revokeAllExcept(keepToken string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for tok := range m.sessions {
		if tok != keepToken {
			delete(m.sessions, tok)
		}
	}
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
