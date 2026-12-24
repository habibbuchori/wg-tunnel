package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"wg-panel/internal/config"
	"wg-panel/internal/crypto"
	"wg-panel/internal/hub"
	"wg-panel/internal/relay"
	"wg-panel/internal/store"
)

type pendingSetup struct {
	Token      string
	TOTPSecret string
	ExpiresAt  time.Time
}

// Server serves the HTTPS management API and (unless APIOnly) the embedded React SPA.
type Server struct {
	cfg             *config.Config
	store           *store.Store
	relay           *relay.Engine
	monitor         *relay.HealthMonitor
	hub             *hub.Engine
	webFS           fs.FS // rooted at web/dist
	certFingerprint string

	sessions    *sessionManager
	authLimiter *rateLimiter

	setupMu sync.Mutex
	pending *pendingSetup

	handler http.Handler
}

// NewServer constructs the hardened HTTP handler stack.
func NewServer(cfg *config.Config, st *store.Store, eng *relay.Engine, embeddedDist fs.FS, certFingerprint string) (*Server, error) {
	var distFS fs.FS
	if embeddedDist != nil {
		sub, err := fs.Sub(embeddedDist, "web/dist")
		if err != nil {
			return nil, fmt.Errorf("sub web/dist fs: %w", err)
		}
		distFS = sub
	}

	s := &Server{
		cfg:             cfg,
		store:           st,
		relay:           eng,
		webFS:           distFS,
		certFingerprint: certFingerprint,
		sessions:        newSessionManager(st),
		authLimiter:     newRateLimiter(5*time.Minute, 12),
	}

	mux := http.NewServeMux()
	// Public endpoints (still gated by accessGuard + secretPath)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/setup/init", s.withRateLimit(s.handleSetupInit))
	mux.HandleFunc("POST /api/setup/complete", s.withRateLimit(s.handleSetupComplete))
	mux.HandleFunc("POST /api/auth/login", s.withRateLimit(s.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Authenticated endpoints
	mux.HandleFunc("GET /api/vault", s.requireAuth(s.handleGetVault))
	mux.HandleFunc("PUT /api/vault", s.requireAuth(s.handlePutVault))

	mux.HandleFunc("GET /api/relays", s.requireAuth(s.handleListRelays))
	mux.HandleFunc("POST /api/relays", s.requireAuth(s.handleCreateRelay))
	mux.HandleFunc("POST /api/relays/reconcile", s.requireAuth(s.handleReconcileRelays))
	mux.HandleFunc("POST /api/relays/{id}/probe", s.requireAuth(s.handleProbeRelay))
	mux.HandleFunc("PATCH /api/relays/{id}", s.requireAuth(s.handlePatchRelay))
	mux.HandleFunc("DELETE /api/relays/{id}", s.requireAuth(s.handleDeleteRelay))

	mux.HandleFunc("GET /api/monitoring/health", s.requireAuth(s.handleMonitoringHealth))

	mux.HandleFunc("GET /api/hub/status", s.requireAuth(s.handleHubStatus))
	mux.HandleFunc("GET /api/hub/flows", s.requireAuth(s.handleHubFlows))
	mux.HandleFunc("PUT /api/hub/sync", s.requireAuth(s.handleHubSync))
	mux.HandleFunc("POST /api/system/mode", s.requireAuth(s.handleSwitchMode))

	mux.HandleFunc("POST /api/auth/change-password", s.requireAuth(s.handleChangePassword))
	mux.HandleFunc("POST /api/auth/recovery-codes/regenerate", s.requireAuth(s.handleRegenerateRecoveryCodes))
	mux.HandleFunc("POST /api/auth/sessions/revoke-others", s.requireAuth(s.handleRevokeOtherSessions))
	mux.HandleFunc("PUT /api/security/session-policy", s.requireAuth(s.handleUpdateSessionPolicy))
	mux.HandleFunc("GET /api/security/audit", s.requireAuth(s.handleAuditLogs))

	// Static SPA (disabled completely if APIOnly == true)
	mux.HandleFunc("/", s.handleSPA)

	var h http.Handler = mux
	h = securityHeadersMiddleware(h)
	h = secretPathMiddleware(cfg, h)
	h = accessGuardMiddleware(cfg, h)
	s.handler = h
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// SetHealthMonitor attaches a running background HealthMonitor instance to the API server.
func (s *Server) SetHealthMonitor(mon *relay.HealthMonitor) {
	s.monitor = mon
}

// SetHubEngine attaches the userspace WireGuard VPS Hub engine to the API server.
func (s *Server) SetHubEngine(eng *hub.Engine) {
	if eng != nil {
		eng.SetStore(s.store)
	}
	s.hub = eng
}

func (s *Server) getHubEngine() *hub.Engine {
	if s.hub == nil {
		s.hub = hub.NewEngine()
		s.hub.SetStore(s.store)
	}
	return s.hub
}

func (s *Server) withRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := extractClientIP(r, s.cfg.TrustProxy)
		key := "unknown"
		if ip != nil {
			key = ip.String()
		}
		if !s.authLimiter.allow(key) {
			writeJSONError(w, http.StatusTooManyRequests, "too many attempts, try again later")
			return
		}
		next(w, r)
	}
}

func (s *Server) currentSession(r *http.Request) (*session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return nil, false
	}
	return s.sessions.get(c.Value)
}

func (s *Server) requireAuth(next func(w http.ResponseWriter, r *http.Request, sess *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.currentSession(r)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r, sess)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	cookiePath := "/"
	if s.cfg.SecretPath != "" {
		cookiePath = s.cfg.SecretPath + "/"
	}
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
		Expires:  expiresAt.UTC(),
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	cookiePath := "/"
	if s.cfg.SecretPath != "" {
		cookiePath = s.cfg.SecretPath + "/"
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
}

func (s *Server) decodeTOTPSecret(stored string) (string, error) {
	if len(s.cfg.ServerKey) == 32 && strings.HasPrefix(stored, "enc:v1:") {
		raw, err := crypto.DecryptAtRest(s.cfg.ServerKey, stored)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	return stored, nil
}

func (s *Server) encodeTOTPSecret(plain string) (string, error) {
	if len(s.cfg.ServerKey) == 32 {
		return crypto.EncryptAtRest(s.cfg.ServerKey, []byte(plain))
	}
	return plain, nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	init, err := s.store.IsInitialized()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read server state")
		return
	}
	sess, auth := s.currentSession(r)
	username := ""
	if auth {
		username = sess.Username
	}
	mode, _ := s.store.GetArchitectureMode()
	policy, _ := s.store.GetSessionPolicy()
	resp := map[string]any{
		"initialized":   init,
		"authenticated": auth,
		"username":      username,
		"sessionPolicy": map[string]any{
			"defaultMaxTtlSec": policy.DefaultMaxTTLSec,
			"idleTtlSec":       policy.IdleTTLSec,
			"minMaxTtlSec":     store.MinSessionMaxTTLSec,
			"maxMaxTtlSec":     store.MaxSessionMaxTTLSec,
		},
		"security": map[string]any{
			"tlsEnabled":            true,
			"mtlsEnabled":           s.cfg.MTLSCACert != "",
			"blockLocalhost":        s.cfg.BlockLocalhost,
			"ipAllowlistActive":     len(s.cfg.IPAllowlist) > 0,
			"secretPathActive":      s.cfg.SecretPath != "",
			"apiOnly":               s.cfg.APIOnly,
			"certFingerprintSha256": s.certFingerprint,
			"relayPortMin":          s.cfg.RelayPortMin,
			"relayPortMax":          s.cfg.RelayPortMax,
			"architectureMode":      mode,
		},
	}
	if auth {
		rem := int64(time.Until(sess.ExpiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		resp["session"] = map[string]any{
			"expiresAt":    sess.ExpiresAt.UTC().Format(time.RFC3339),
			"createdAt":    sess.CreatedAt.UTC().Format(time.RFC3339),
			"idleTtlSec":   int64(sess.IdleTTL.Seconds()),
			"remainingSec": rem,
			"activeCount":  s.sessions.countActive(),
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetupInit(w http.ResponseWriter, r *http.Request) {
	init, err := s.store.IsInitialized()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}
	if init {
		writeJSONError(w, http.StatusConflict, "panel is already initialized")
		return
	}

	var req struct {
		Username string `json:"username"`
	}
	_ = decodeJSONBody(r, &req, 8*1024)
	account := strings.TrimSpace(req.Username)
	if account == "" {
		account = "admin"
	}

	totpSecret, err := crypto.GenerateTOTPSecret()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate TOTP secret")
		return
	}
	token, err := crypto.RandomTokenHex(24)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate setup token")
		return
	}

	s.setupMu.Lock()
	s.pending = &pendingSetup{
		Token:      token,
		TOTPSecret: totpSecret,
		ExpiresAt:  time.Now().Add(15 * time.Minute),
	}
	s.setupMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"setupToken": token,
		"totpSecret": totpSecret,
		"otpauthUri": crypto.BuildOTPAuthURI("WG-Panel", account, totpSecret),
	})
}

func (s *Server) handleSetupComplete(w http.ResponseWriter, r *http.Request) {
	init, err := s.store.IsInitialized()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}
	if init {
		writeJSONError(w, http.StatusConflict, "panel is already initialized")
		return
	}

	var req struct {
		SetupToken       string          `json:"setupToken"`
		Username         string          `json:"username"`
		Password         string          `json:"password"`
		TOTPCode         string          `json:"totpCode"`
		InitialVault     store.VaultBlob `json:"initialVault"`
		ArchitectureMode string          `json:"architectureMode"`
		HubListenPort    int             `json:"hubListenPort"`
		VPNCidr          string          `json:"vpnCidr"`
	}
	if err := decodeJSONBody(r, &req, 4*1024*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if len(req.Username) < 3 || len(req.Username) > 64 {
		writeJSONError(w, http.StatusBadRequest, "username must be 3-64 characters")
		return
	}
	if len(req.Password) < 12 {
		writeJSONError(w, http.StatusBadRequest, "password must be at least 12 characters")
		return
	}
	if req.InitialVault.Ciphertext == "" || req.InitialVault.IV == "" || req.InitialVault.Salt == "" || req.InitialVault.Iterations < 100000 {
		writeJSONError(w, http.StatusBadRequest, "valid client-side encrypted initialVault is required")
		return
	}

	s.setupMu.Lock()
	p := s.pending
	s.setupMu.Unlock()

	if p == nil || time.Now().After(p.ExpiresAt) || !constantTimeEquals(req.SetupToken, p.Token) {
		writeJSONError(w, http.StatusBadRequest, "invalid or expired setup session")
		return
	}

	step, ok := crypto.VerifyTOTP(p.TOTPSecret, req.TOTPCode, time.Now())
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid 2FA TOTP code")
		return
	}

	pwHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	plainRecovery, hashedRecovery, err := crypto.GenerateRecoveryCodes(8)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate recovery codes")
		return
	}
	storedTOTP, err := s.encodeTOTPSecret(p.TOTPSecret)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to protect TOTP secret")
		return
	}

	err = s.store.CompleteSetup(store.AdminConfig{
		Username:          req.Username,
		PasswordHash:      pwHash,
		TOTPSecret:        storedTOTP,
		RecoveryCodeHashs: hashedRecovery,
	}, req.InitialVault)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyInit) {
			writeJSONError(w, http.StatusConflict, "panel is already initialized")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to persist setup")
		return
	}

	s.setupMu.Lock()
	s.pending = nil
	s.setupMu.Unlock()

	archMode := strings.TrimSpace(req.ArchitectureMode)
	if archMode != "vps_hub" {
		archMode = "zero_knowledge"
	}
	_ = s.store.SetArchitectureMode(archMode)

	var hubResp map[string]any
	if archMode == "vps_hub" {
		listenPort := req.HubListenPort
		if listenPort < s.cfg.RelayPortMin || listenPort > s.cfg.RelayPortMax {
			listenPort = s.cfg.RelayPortMin
		}
		vpnCidr := strings.TrimSpace(req.VPNCidr)
		if vpnCidr == "" {
			vpnCidr = "10.100.0.0/24"
		}
		hubState, hErr := s.initAndStartVPSHub(listenPort, vpnCidr)
		if hErr != nil {
			// Roll back mode safely to zero_knowledge if hub socket bind fails
			_ = s.store.SetArchitectureMode("zero_knowledge")
			_ = s.store.ClearVPSHubState()
			archMode = "zero_knowledge"
		} else {
			hubResp = map[string]any{
				"publicKey":  hubState.PublicKey,
				"listenPort": hubState.ListenPort,
				"hubIp":      hubState.HubIP,
				"vpnCidr":    hubState.VPNCidr,
			}
		}
	}

	s.sessions.checkAndMarkTOTPStep(step)
	policy, _ := s.store.GetSessionPolicy()
	sess, err := s.sessions.create(
		req.Username,
		time.Duration(policy.DefaultMaxTTLSec)*time.Second,
		time.Duration(policy.IdleTTLSec)*time.Second,
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, sess.Token, sess.ExpiresAt)

	respBody := map[string]any{
		"username":         req.Username,
		"recoveryCodes":    plainRecovery,
		"architectureMode": archMode,
	}
	if hubResp != nil {
		respBody["hub"] = hubResp
	}
	writeJSON(w, http.StatusCreated, respBody)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	admin, err := s.store.GetAdmin()
	if errors.Is(err, store.ErrNotInitialized) {
		writeJSONError(w, http.StatusPreconditionFailed, "panel is not initialized")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}

	var req struct {
		Username           string `json:"username"`
		Password           string `json:"password"`
		TOTPCode           string `json:"totpCode"`
		RecoveryCode       string `json:"recoveryCode"`
		SessionDurationSec int64  `json:"sessionDurationSec"`
	}
	if err := decodeJSONBody(r, &req, 8*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	userOK := constantTimeEquals(strings.TrimSpace(req.Username), admin.Username)
	passOK, _ := crypto.VerifyPassword(req.Password, admin.PasswordHash)
	if !userOK || !passOK {
		_ = s.store.AddAuditLog("LOGIN_FAIL", "Invalid credentials")
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials or 2FA code")
		return
	}

	secondFactorOK := false
	if strings.TrimSpace(req.RecoveryCode) != "" {
		if idx, ok := crypto.VerifyRecoveryCode(req.RecoveryCode, admin.RecoveryCodeHashs); ok {
			// Consume single-use recovery code
			remaining := append([]string{}, admin.RecoveryCodeHashs[:idx]...)
			remaining = append(remaining, admin.RecoveryCodeHashs[idx+1:]...)
			if err := s.store.UpdateRecoveryCodes(remaining); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to update recovery codes")
				return
			}
			admin.RecoveryCodeHashs = remaining
			secondFactorOK = true
			_ = s.store.AddAuditLog("LOGIN_RECOVERY", "Authenticated using single-use recovery code")
		}
	} else {
		totpSecret, err := s.decodeTOTPSecret(admin.TOTPSecret)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to load TOTP secret")
			return
		}
		if step, ok := crypto.VerifyTOTP(totpSecret, req.TOTPCode, time.Now()); ok {
			if s.sessions.checkAndMarkTOTPStep(step) {
				secondFactorOK = true
			}
		}
	}

	if !secondFactorOK {
		_ = s.store.AddAuditLog("LOGIN_FAIL_2FA", "Invalid or replayed 2FA token")
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials or 2FA code")
		return
	}

	policy, _ := s.store.GetSessionPolicy()
	durSec := req.SessionDurationSec
	if durSec <= 0 {
		durSec = policy.DefaultMaxTTLSec
	}
	if durSec < store.MinSessionMaxTTLSec {
		durSec = store.MinSessionMaxTTLSec
	}
	if durSec > store.MaxSessionMaxTTLSec {
		durSec = store.MaxSessionMaxTTLSec
	}
	sess, err := s.sessions.create(
		admin.Username,
		time.Duration(durSec)*time.Second,
		time.Duration(policy.IdleTTLSec)*time.Second,
	)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, sess.Token, sess.ExpiresAt)
	_ = s.store.AddAuditLog("LOGIN_OK", "Admin session started")

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":          true,
		"username":               admin.Username,
		"remainingRecoveryCodes": len(admin.RecoveryCodeHashs),
		"sessionExpiresAt":       sess.ExpiresAt.UTC().Format(time.RFC3339),
		"sessionDurationSec":     durSec,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.sessions.delete(c.Value)
	}
	s.clearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleGetVault(w http.ResponseWriter, r *http.Request, _ *session) {
	v, err := s.store.GetVault()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load encrypted vault")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handlePutVault(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		Ciphertext      string `json:"ciphertext"`
		IV              string `json:"iv"`
		Salt            string `json:"salt"`
		Iterations      int    `json:"iterations"`
		ExpectedVersion int    `json:"expectedVersion"`
	}
	if err := decodeJSONBody(r, &req, 10*1024*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid vault payload")
		return
	}
	if req.Ciphertext == "" || req.IV == "" || req.Salt == "" || req.Iterations < 100000 {
		writeJSONError(w, http.StatusBadRequest, "missing encrypted vault fields")
		return
	}

	updated, err := s.store.UpdateVault(store.VaultBlob{
		Ciphertext: req.Ciphertext,
		IV:         req.IV,
		Salt:       req.Salt,
		Iterations: req.Iterations,
	}, req.ExpectedVersion)
	if errors.Is(err, store.ErrVersionConflict) {
		writeJSONError(w, http.StatusConflict, "vault version conflict — reload latest encrypted vault")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to persist encrypted vault")
		return
	}
	_ = s.store.AddAuditLog("VAULT_UPDATE", fmt.Sprintf("Encrypted vault updated to v%d", updated.Version))
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   updated.Version,
		"updatedAt": updated.UpdatedAt,
	})
}

type relayAPIResponse struct {
	store.RelayRecord
	Stats relay.RelayStats `json:"stats"`
}

func (s *Server) handleListRelays(w http.ResponseWriter, r *http.Request, _ *session) {
	records, err := s.store.ListRelays()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list relays")
		return
	}
	allStats := s.relay.AllStats()
	items := make([]relayAPIResponse, 0, len(records))
	for _, rec := range records {
		st, ok := allStats[rec.ID]
		if !ok {
			st = relay.EmptyRelayStats("")
		}
		st.Diagnosis = relay.DiagnoseRelay(rec.Enabled, st)
		items = append(items, relayAPIResponse{
			RelayRecord: rec,
			Stats:       st,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"relays": items,
		"portRange": map[string]int{
			"min": s.cfg.RelayPortMin,
			"max": s.cfg.RelayPortMax,
		},
	})
}

func (s *Server) handleCreateRelay(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		ID      string `json:"id"`
		PortA   int    `json:"portA"`
		PortB   int    `json:"portB"`
		Enabled *bool  `json:"enabled"`
		MaxBps  int64  `json:"maxBps"`
	}
	if err := decodeJSONBody(r, &req, 16*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid relay request")
		return
	}

	relayID := strings.TrimSpace(req.ID)
	if relayID == "" {
		relayID = uuid.NewString()
	}

	portA, portB := req.PortA, req.PortB
	if portA == 0 && portB == 0 {
		var err error
		portA, portB, err = s.store.FindFreePortPair(s.cfg.RelayPortMin, s.cfg.RelayPortMax)
		if err != nil {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
	} else {
		if portA < s.cfg.RelayPortMin || portA > s.cfg.RelayPortMax ||
			portB < s.cfg.RelayPortMin || portB > s.cfg.RelayPortMax || portA == portB {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("ports must be distinct and within %d..%d", s.cfg.RelayPortMin, s.cfg.RelayPortMax))
			return
		}
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.MaxBps < 0 {
		req.MaxBps = 0
	}

	rec, err := s.store.CreateRelay(store.RelayRecord{
		ID:      relayID,
		PortA:   portA,
		PortB:   portB,
		Enabled: enabled,
		MaxBps:  req.MaxBps,
	})
	if errors.Is(err, store.ErrPortInUse) {
		writeJSONError(w, http.StatusConflict, "requested port pair is already allocated")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create relay")
		return
	}

	if rec.Enabled {
		if err := s.relay.StartTunnel(relay.TunnelConfig{
			ID:      rec.ID,
			PortA:   rec.PortA,
			PortB:   rec.PortB,
			Enabled: rec.Enabled,
			MaxBps:  rec.MaxBps,
		}); err != nil {
			_ = s.store.DeleteRelay(rec.ID)
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("failed to bind UDP relay sockets: %v", err))
			return
		}
	}

	_ = s.store.AddAuditLog("RELAY_CREATE", fmt.Sprintf("Relay %s allocated (%d <-> %d)", rec.ID[:min(8, len(rec.ID))], rec.PortA, rec.PortB))
	st := s.relay.GetStats(rec.ID)
	st.Diagnosis = relay.DiagnoseRelay(rec.Enabled, st)
	writeJSON(w, http.StatusCreated, relayAPIResponse{
		RelayRecord: *rec,
		Stats:       st,
	})
}

func (s *Server) handleReconcileRelays(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		Relays []struct {
			ID      string `json:"id"`
			PortA   int    `json:"portA"`
			PortB   int    `json:"portB"`
			Enabled bool   `json:"enabled"`
			MaxBps  int64  `json:"maxBps"`
		} `json:"relays"`
	}
	if err := decodeJSONBody(r, &req, 1024*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid reconcile payload")
		return
	}

	created := 0
	updated := 0
	for _, item := range req.Relays {
		if item.ID == "" || item.PortA == 0 || item.PortB == 0 || item.PortA == item.PortB {
			continue
		}
		if item.PortA < s.cfg.RelayPortMin || item.PortA > s.cfg.RelayPortMax ||
			item.PortB < s.cfg.RelayPortMin || item.PortB > s.cfg.RelayPortMax {
			continue
		}
		existing, err := s.store.GetRelay(item.ID)
		if errors.Is(err, store.ErrNotFound) {
			rec, cErr := s.store.CreateRelay(store.RelayRecord{
				ID:      item.ID,
				PortA:   item.PortA,
				PortB:   item.PortB,
				Enabled: item.Enabled,
				MaxBps:  item.MaxBps,
			})
			if cErr != nil {
				continue
			}
			if rec.Enabled {
				_ = s.relay.StartTunnel(relay.TunnelConfig{
					ID: rec.ID, PortA: rec.PortA, PortB: rec.PortB, Enabled: rec.Enabled, MaxBps: rec.MaxBps,
				})
			}
			created++
		} else if err == nil {
			rec, uErr := s.store.UpdateRelay(existing.ID, item.Enabled, item.MaxBps)
			if uErr == nil {
				_ = s.relay.UpdateTunnel(relay.TunnelConfig{
					ID: rec.ID, PortA: rec.PortA, PortB: rec.PortB, Enabled: rec.Enabled, MaxBps: rec.MaxBps,
				})
				updated++
			}
		}
	}

	_ = s.store.AddAuditLog("RELAY_RECONCILE", fmt.Sprintf("Reconciled relays (created=%d, updated=%d)", created, updated))
	writeJSON(w, http.StatusOK, map[string]int{"created": created, "updated": updated})
}

func (s *Server) handlePatchRelay(w http.ResponseWriter, r *http.Request, _ *session) {
	id := r.PathValue("id")
	existing, err := s.store.GetRelay(id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "relay not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}

	var req struct {
		Enabled *bool  `json:"enabled"`
		MaxBps  *int64 `json:"maxBps"`
	}
	if err := decodeJSONBody(r, &req, 8*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid patch payload")
		return
	}

	enabled := existing.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	maxBps := existing.MaxBps
	if req.MaxBps != nil && *req.MaxBps >= 0 {
		maxBps = *req.MaxBps
	}

	rec, err := s.store.UpdateRelay(id, enabled, maxBps)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to update relay")
		return
	}

	if err := s.relay.UpdateTunnel(relay.TunnelConfig{
		ID:      rec.ID,
		PortA:   rec.PortA,
		PortB:   rec.PortB,
		Enabled: rec.Enabled,
		MaxBps:  rec.MaxBps,
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("failed to apply relay state: %v", err))
		return
	}

	if !rec.Enabled && s.monitor != nil {
		s.monitor.OnRelayDisabled(rec.ID)
	}

	_ = s.store.AddAuditLog("RELAY_TOGGLE", fmt.Sprintf("Relay %s enabled=%v", id[:min(8, len(id))], rec.Enabled))
	st := s.relay.GetStats(rec.ID)
	st.Diagnosis = relay.DiagnoseRelay(rec.Enabled, st)
	writeJSON(w, http.StatusOK, relayAPIResponse{
		RelayRecord: *rec,
		Stats:       st,
	})
}

func (s *Server) handleProbeRelay(w http.ResponseWriter, r *http.Request, _ *session) {
	id := r.PathValue("id")
	rec, err := s.store.GetRelay(id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "relay not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}

	window := 2 * time.Second
	if !rec.Enabled {
		window = 0
	}
	probe := s.relay.ProbeTunnel(r.Context(), rec.ID, rec.Enabled, window)
	writeJSON(w, http.StatusOK, map[string]any{
		"relayId":           rec.ID,
		"portA":             rec.PortA,
		"portB":             rec.PortB,
		"enabled":           rec.Enabled,
		"checkedAt":         probe.CheckedAt,
		"probeDurationMs":   probe.ProbeDurationMs,
		"deltaSideAPackets": probe.DeltaSideAPackets,
		"deltaSideBPackets": probe.DeltaSideBPackets,
		"deltaHandshakes":   probe.DeltaHandshakes,
		"stats":             probe.Stats,
	})
}

func (s *Server) handleDeleteRelay(w http.ResponseWriter, r *http.Request, _ *session) {
	id := r.PathValue("id")
	s.relay.StopTunnel(id)
	if s.monitor != nil {
		s.monitor.OnRelayDeleted(id)
	}
	if err := s.store.DeleteRelay(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "relay not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to delete relay")
		return
	}
	_ = s.store.AddAuditLog("RELAY_DELETE", fmt.Sprintf("Relay %s deleted", id[:min(8, len(id))]))
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleMonitoringHealth(w http.ResponseWriter, r *http.Request, _ *session) {
	rangeKey := strings.TrimSpace(r.URL.Query().Get("range"))
	relayID := strings.TrimSpace(r.URL.Query().Get("relayId"))

	mon := s.monitor
	if mon == nil {
		mon = relay.NewHealthMonitor(s.relay, s.store)
	}
	report, err := mon.BuildHealthReport(rangeKey, relayID, time.Now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load monitoring health report")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

type hubSyncConfigBlob struct {
	EnforceACL bool             `json:"enforceAcl"`
	Peers      []hub.PeerConfig `json:"peers"`
	ACLRules   []hub.ACLRule    `json:"aclRules"`
}

func (s *Server) initAndStartVPSHub(listenPort int, vpnCidr string) (*store.VPSHubState, error) {
	privB64, pubB64, err := hub.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	encPriv, err := s.encodeTOTPSecret(privB64)
	if err != nil {
		return nil, err
	}
	hubIP := hub.ComputeDefaultHubIP(vpnCidr)
	st := store.VPSHubState{
		Enabled:       true,
		ListenPort:    listenPort,
		HubIP:         hubIP,
		VPNCidr:       vpnCidr,
		PrivateKeyEnc: encPriv,
		PublicKey:     pubB64,
		ConfigJSON:    `{"enforceAcl":false,"peers":[],"aclRules":[]}`,
	}
	if err := s.getHubEngine().Start(hub.HubRuntimeConfig{
		Enabled:    true,
		ListenPort: st.ListenPort,
		HubIP:      st.HubIP,
		VPNCidr:    st.VPNCidr,
		PrivateKey: privB64,
		PublicKey:  st.PublicKey,
		EnforceACL: false,
	}); err != nil {
		return nil, err
	}
	if err := s.store.SaveVPSHubState(st); err != nil {
		s.getHubEngine().Stop()
		return nil, err
	}
	return &st, nil
}

func (s *Server) handleHubStatus(w http.ResponseWriter, r *http.Request, _ *session) {
	mode, err := s.store.GetArchitectureMode()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read architecture mode")
		return
	}
	st := s.getHubEngine().Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"architectureMode": mode,
		"hub":              st,
	})
}

func (s *Server) handleHubFlows(w http.ResponseWriter, r *http.Request, _ *session) {
	mode, err := s.store.GetArchitectureMode()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read architecture mode")
		return
	}
	if mode != "vps_hub" {
		writeJSONError(w, http.StatusConflict, "traffic flow recording is only available in vps_hub mode")
		return
	}

	q := r.URL.Query()
	dstPort, _ := strconv.Atoi(strings.TrimSpace(q.Get("port")))
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	filter := store.HubFlowFilter{
		SrcIP:         strings.TrimSpace(q.Get("srcIp")),
		DstIP:         strings.TrimSpace(q.Get("dstIp")),
		DstPort:       dstPort,
		Proto:         hub.ParseProtoFilter(q.Get("proto")),
		BlockedFilter: strings.TrimSpace(q.Get("blocked")),
		Limit:         limit,
	}

	report, err := s.getHubEngine().QueryFlows(q.Get("range"), filter, time.Now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load hub traffic flows")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleHubSync(w http.ResponseWriter, r *http.Request, _ *session) {
	mode, err := s.store.GetArchitectureMode()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read architecture mode")
		return
	}
	if mode != "vps_hub" {
		writeJSONError(w, http.StatusConflict, "VPS Hub sync is only available in vps_hub mode")
		return
	}

	var req struct {
		VPNCidr    string           `json:"vpnCidr"`
		HubIP      string           `json:"hubIp"`
		ListenPort int              `json:"listenPort"`
		EnforceACL bool             `json:"enforceAcl"`
		Peers      []hub.PeerConfig `json:"peers"`
		ACLRules   []hub.ACLRule    `json:"aclRules"`
	}
	if err := decodeJSONBody(r, &req, 2*1024*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid hub sync payload")
		return
	}

	hubState, err := s.store.GetVPSHubState()
	if errors.Is(err, store.ErrNotFound) {
		listenPort := req.ListenPort
		if listenPort < s.cfg.RelayPortMin || listenPort > s.cfg.RelayPortMax {
			listenPort = s.cfg.RelayPortMin
		}
		vpnCidr := strings.TrimSpace(req.VPNCidr)
		if vpnCidr == "" {
			vpnCidr = "10.100.0.0/24"
		}
		hubState, err = s.initAndStartVPSHub(listenPort, vpnCidr)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("failed to initialize VPS Hub: %v", err))
			return
		}
	} else if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load VPS Hub state")
		return
	}

	privB64, err := s.decodeTOTPSecret(hubState.PrivateKeyEnc)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to decrypt VPS Hub key")
		return
	}

	if req.ListenPort >= s.cfg.RelayPortMin && req.ListenPort <= s.cfg.RelayPortMax {
		hubState.ListenPort = req.ListenPort
	}
	if strings.TrimSpace(req.VPNCidr) != "" {
		hubState.VPNCidr = strings.TrimSpace(req.VPNCidr)
	}
	if strings.TrimSpace(req.HubIP) != "" {
		hubState.HubIP = strings.TrimSpace(req.HubIP)
	} else if hubState.HubIP == "" {
		hubState.HubIP = hub.ComputeDefaultHubIP(hubState.VPNCidr)
	}

	cfgBlobBytes, err := json.Marshal(hubSyncConfigBlob{
		EnforceACL: req.EnforceACL,
		Peers:      req.Peers,
		ACLRules:   req.ACLRules,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode hub config")
		return
	}
	hubState.ConfigJSON = string(cfgBlobBytes)
	hubState.Enabled = true

	if err := s.getHubEngine().Sync(hub.HubRuntimeConfig{
		Enabled:    true,
		ListenPort: hubState.ListenPort,
		HubIP:      hubState.HubIP,
		VPNCidr:    hubState.VPNCidr,
		PrivateKey: privB64,
		PublicKey:  hubState.PublicKey,
		EnforceACL: req.EnforceACL,
		Peers:      req.Peers,
		ACLRules:   req.ACLRules,
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("failed to apply VPS Hub config: %v", err))
		return
	}

	if err := s.store.SaveVPSHubState(*hubState); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to persist VPS Hub config")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"architectureMode": mode,
		"hub":              s.getHubEngine().Status(),
	})
}

func (s *Server) handleSwitchMode(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		Mode          string `json:"mode"`
		HubListenPort int    `json:"hubListenPort"`
		VPNCidr       string `json:"vpnCidr"`
	}
	if err := decodeJSONBody(r, &req, 16*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid mode switch payload")
		return
	}
	mode := strings.TrimSpace(req.Mode)
	if mode != "zero_knowledge" && mode != "vps_hub" {
		writeJSONError(w, http.StatusBadRequest, "mode must be 'zero_knowledge' or 'vps_hub'")
		return
	}

	if mode == "zero_knowledge" {
		// Stop userspace WireGuard Hub and wipe all Hub keys & IP/port flows from SQLite + RAM
		s.getHubEngine().Stop()
		s.getHubEngine().ResetFlows()
		if err := s.store.ClearVPSHubState(); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to clear VPS Hub state")
			return
		}
		if err := s.store.SetArchitectureMode("zero_knowledge"); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to update architecture mode")
			return
		}
		// Restart enabled Blind UDP Relays
		if relays, err := s.store.ListRelays(); err == nil {
			for _, rec := range relays {
				if rec.Enabled {
					_ = s.relay.StartTunnel(relay.TunnelConfig{
						ID: rec.ID, PortA: rec.PortA, PortB: rec.PortB, Enabled: rec.Enabled, MaxBps: rec.MaxBps,
					})
				}
			}
		}
		_ = s.store.AddAuditLog("MODE_SWITCH", "Switched to zero_knowledge (Blind UDP Relay, 0 WG keys on VPS)")
		writeJSON(w, http.StatusOK, map[string]any{
			"architectureMode": "zero_knowledge",
		})
		return
	}

	// Switching to vps_hub: release Blind UDP Relay sockets first to avoid UDP port conflict
	s.relay.Shutdown()

	listenPort := req.HubListenPort
	if listenPort < s.cfg.RelayPortMin || listenPort > s.cfg.RelayPortMax {
		listenPort = s.cfg.RelayPortMin
	}
	vpnCidr := strings.TrimSpace(req.VPNCidr)
	if vpnCidr == "" {
		vpnCidr = "10.100.0.0/24"
	}

	hubState, err := s.initAndStartVPSHub(listenPort, vpnCidr)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("failed to start VPS Hub: %v", err))
		return
	}
	if err := s.store.SetArchitectureMode("vps_hub"); err != nil {
		s.getHubEngine().Stop()
		writeJSONError(w, http.StatusInternalServerError, "failed to persist vps_hub mode")
		return
	}
	_ = s.store.AddAuditLog("MODE_SWITCH", fmt.Sprintf("Switched to vps_hub (WireGuard Hub UDP:%d)", hubState.ListenPort))
	writeJSON(w, http.StatusOK, map[string]any{
		"architectureMode": "vps_hub",
		"hub": map[string]any{
			"publicKey":  hubState.PublicKey,
			"listenPort": hubState.ListenPort,
			"hubIp":      hubState.HubIP,
			"vpnCidr":    hubState.VPNCidr,
		},
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		TOTPCode        string `json:"totpCode"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSONBody(r, &req, 8*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid payload")
		return
	}

	admin, err := s.store.GetAdmin()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}
	okPass, _ := crypto.VerifyPassword(req.CurrentPassword, admin.PasswordHash)
	totpSecret, err := s.decodeTOTPSecret(admin.TOTPSecret)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load TOTP secret")
		return
	}
	step, okTOTP := crypto.VerifyTOTP(totpSecret, req.TOTPCode, time.Now())
	if !okPass || !okTOTP || !s.sessions.checkAndMarkTOTPStep(step) {
		writeJSONError(w, http.StatusUnauthorized, "invalid current password or 2FA code")
		return
	}

	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.UpdatePassword(newHash); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	s.sessions.revokeAllExcept(sess.TokenHash)
	_ = s.store.AddAuditLog("PASSWORD_CHANGE", "Admin login password rotated")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateSessionPolicy(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		DefaultMaxTTLSec int64 `json:"defaultMaxTtlSec"`
		IdleTTLSec       int64 `json:"idleTtlSec"`
	}
	if err := decodeJSONBody(r, &req, 8*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	policy := store.SessionPolicy{
		DefaultMaxTTLSec: req.DefaultMaxTTLSec,
		IdleTTLSec:       req.IdleTTLSec,
	}
	if err := s.store.SetSessionPolicy(policy); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.sessions.updateIdleTTL(time.Duration(policy.IdleTTLSec) * time.Second)
	_ = s.store.AddAuditLog("SESSION_POLICY_UPDATE", fmt.Sprintf("Session policy updated (default=%ds idle=%ds)", policy.DefaultMaxTTLSec, policy.IdleTTLSec))
	writeJSON(w, http.StatusOK, map[string]any{
		"defaultMaxTtlSec": policy.DefaultMaxTTLSec,
		"idleTtlSec":       policy.IdleTTLSec,
		"minMaxTtlSec":     store.MinSessionMaxTTLSec,
		"maxMaxTtlSec":     store.MaxSessionMaxTTLSec,
	})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request, sess *session) {
	s.sessions.revokeAllExcept(sess.TokenHash)
	_ = s.store.AddAuditLog("SESSIONS_REVOKED", "Other active admin sessions revoked")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"activeCount": s.sessions.countActive(),
	})
}

func (s *Server) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request, _ *session) {
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		TOTPCode        string `json:"totpCode"`
	}
	if err := decodeJSONBody(r, &req, 8*1024); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid payload")
		return
	}

	admin, err := s.store.GetAdmin()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "database error")
		return
	}
	okPass, _ := crypto.VerifyPassword(req.CurrentPassword, admin.PasswordHash)
	totpSecret, err := s.decodeTOTPSecret(admin.TOTPSecret)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load TOTP secret")
		return
	}
	step, okTOTP := crypto.VerifyTOTP(totpSecret, req.TOTPCode, time.Now())
	if !okPass || !okTOTP || !s.sessions.checkAndMarkTOTPStep(step) {
		writeJSONError(w, http.StatusUnauthorized, "invalid current password or 2FA code")
		return
	}

	plain, hashes, err := crypto.GenerateRecoveryCodes(8)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate recovery codes")
		return
	}
	if err := s.store.UpdateRecoveryCodes(hashes); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to store recovery codes")
		return
	}
	_ = s.store.AddAuditLog("RECOVERY_REGEN", "2FA recovery codes regenerated")
	writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": plain})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request, _ *session) {
	logs, err := s.store.ListAuditLogs(50)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to read audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if s.cfg.APIOnly || s.webFS == nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "endpoint not found")
		return
	}

	cleanPath := strings.TrimPrefix(r.URL.Path, "/")
	if cleanPath == "" || cleanPath == "index.html" {
		s.serveIndexHTML(w)
		return
	}

	if f, err := s.webFS.Open(cleanPath); err == nil {
		stat, sErr := f.Stat()
		_ = f.Close()
		if sErr == nil && !stat.IsDir() {
			http.FileServer(http.FS(s.webFS)).ServeHTTP(w, r)
			return
		}
	}

	s.serveIndexHTML(w)
}

func (s *Server) serveIndexHTML(w http.ResponseWriter) {
	raw, err := fs.ReadFile(s.webFS, "index.html")
	if err != nil {
		http.Error(w, "UI bundle unavailable", http.StatusServiceUnavailable)
		return
	}
	metaTag := fmt.Sprintf(`<meta name="wgp-base" content="%s" /><meta name="wgp-mode" content="vps" />`, htmlEscapeAttr(s.cfg.SecretPath))
	html := strings.Replace(string(raw), "</head>", "  "+metaTag+"\n  </head>", 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, html)
}

func htmlEscapeAttr(s string) string {
	r := strings.NewReplacer(`&`, `&amp;`, `"`, `&quot;`, `<`, `&lt;`, `>`, `&gt;`)
	return r.Replace(s)
}

func decodeJSONBody(r *http.Request, dst any, maxBytes int64) error {
	defer r.Body.Close()
	limited := io.LimitReader(r.Body, maxBytes)
	dec := json.NewDecoder(limited)
	return dec.Decode(dst)
}
