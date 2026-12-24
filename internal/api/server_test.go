package api

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"wg-panel/internal/config"
	"wg-panel/internal/crypto"
	"wg-panel/internal/hub"
	"wg-panel/internal/relay"
	"wg-panel/internal/store"
)

func newTestServer(t *testing.T, mutate func(*config.Config)) (*Server, *store.Store, *relay.Engine) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng := relay.NewEngine("127.0.0.1")
	t.Cleanup(func() { eng.Shutdown() })

	cfg := &config.Config{
		ListenAddr:     ":8443",
		DataDir:        t.TempDir(),
		BlockLocalhost: true,
		TrustProxy:     false,
		RelayBindIP:    "127.0.0.1",
		RelayPortMin:   52000,
		RelayPortMax:   52200,
	}
	if mutate != nil {
		mutate(cfg)
	}

	fakeDist := fstest.MapFS{
		"web/dist/index.html": {Data: []byte("<html><head></head><body>OK</body></html>")},
	}

	srv, err := NewServer(cfg, st, eng, fakeDist, "AABBCCDD")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, st, eng
}

func doReq(srv http.Handler, method, target string, remoteAddr string, body any, cookies []*http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, target, &buf)
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr
}

func TestAntiLocalhostAndSecretPathAndAPIOnly(t *testing.T) {
	srv, _, _ := newTestServer(t, func(c *config.Config) {
		c.BlockLocalhost = true
		c.TrustProxy = false
		c.SecretPath = "/hidden-gate"
		c.APIOnly = true
	})

	// 1. Localhost must be blocked with 403 even if attacker spoofs X-Forwarded-For!
	req := httptest.NewRequest(http.MethodGet, "/hidden-gate/api/status", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for localhost with spoofed XFF, got %d", rr.Code)
	}

	// 2. Non-localhost hitting wrong path -> 404 stealth
	rr = doReq(srv, http.MethodGet, "/api/status", "203.0.113.9:12345", nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 outside secret path, got %d", rr.Code)
	}

	// 3. Non-localhost hitting secret path /api/status -> 200
	rr = doReq(srv, http.MethodGet, "/hidden-gate/api/status", "203.0.113.9:12345", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on secret path /api/status, got %d", rr.Code)
	}

	// 4. APIOnly=true -> SPA root returns 404
	rr = doReq(srv, http.MethodGet, "/hidden-gate/", "203.0.113.9:12345", nil, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for SPA when APIOnly=true, got %d", rr.Code)
	}
}

func TestIPAllowlist(t *testing.T) {
	_, cidr, _ := net.ParseCIDR("203.0.113.0/24")
	srv, _, _ := newTestServer(t, func(c *config.Config) {
		c.IPAllowlist = []*net.IPNet{cidr}
	})

	rr := doReq(srv, http.MethodGet, "/api/status", "198.51.100.5:4444", nil, nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted IP, got %d", rr.Code)
	}

	rr = doReq(srv, http.MethodGet, "/api/status", "203.0.113.42:4444", nil, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted IP, got %d", rr.Code)
	}
}

func TestFullSetupAuthVaultRelayLifecycle(t *testing.T) {
	srv, _, _ := newTestServer(t, nil)
	remote := "203.0.113.10:55555"

	// 1. Setup init
	rr := doReq(srv, http.MethodPost, "/api/setup/init", remote, map[string]string{"username": "habib"}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("setup/init failed: %d %s", rr.Code, rr.Body.String())
	}
	var initResp struct {
		SetupToken string `json:"setupToken"`
		TOTPSecret string `json:"totpSecret"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)

	code, err := crypto.GenerateTOTPCode(initResp.TOTPSecret, time.Now())
	if err != nil {
		t.Fatalf("generate totp: %v", err)
	}

	// 2. Complete setup with client-encrypted vault
	rr = doReq(srv, http.MethodPost, "/api/setup/complete", remote, map[string]any{
		"setupToken": initResp.SetupToken,
		"username":   "habib",
		"password":   "StrongAdminPass!2026",
		"totpCode":   code,
		"initialVault": map[string]any{
			"ciphertext": "ZW5jcnlwdGVkLXYx",
			"iv":         "MTIzNDU2Nzg5MDEy",
			"salt":       "c2FsdC12MQ==",
			"iterations": 600000,
		},
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup/complete failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()
	var compResp struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &compResp)
	if len(compResp.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes, got %d", len(compResp.RecoveryCodes))
	}

	// 3. Get vault
	rr = doReq(srv, http.MethodGet, "/api/vault", remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/vault failed: %d", rr.Code)
	}

	// 4. Update vault v1 -> v2
	rr = doReq(srv, http.MethodPut, "/api/vault", remote, map[string]any{
		"ciphertext":      "ZW5jcnlwdGVkLXYy",
		"iv":              "aXYtdjI=",
		"salt":            "c2FsdC12MQ==",
		"iterations":      600000,
		"expectedVersion": 1,
	}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/vault failed: %d %s", rr.Code, rr.Body.String())
	}

	// 5. Update vault with stale version 1 -> 409 Conflict
	rr = doReq(srv, http.MethodPut, "/api/vault", remote, map[string]any{
		"ciphertext":      "stale",
		"iv":              "aXY=",
		"salt":            "c2FsdA==",
		"iterations":      600000,
		"expectedVersion": 1,
	}, cookies)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict, got %d", rr.Code)
	}

	// 6. Create relay -> list -> toggle -> delete
	rr = doReq(srv, http.MethodPost, "/api/relays", remote, map[string]any{}, cookies)
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/relays failed: %d %s", rr.Code, rr.Body.String())
	}
	var created relayAPIResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &created)
	if created.ID == "" || created.PortA == 0 || created.PortB == 0 {
		t.Fatalf("unexpected created relay: %+v", created)
	}

	rr = doReq(srv, http.MethodPatch, "/api/relays/"+created.ID, remote, map[string]any{"enabled": false}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("PATCH /api/relays failed: %d %s", rr.Code, rr.Body.String())
	}

	// Probe disabled relay -> 200 OK instant with RELAY_DISABLED
	rr = doReq(srv, http.MethodPost, "/api/relays/"+created.ID+"/probe", remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/relays/{id}/probe failed: %d %s", rr.Code, rr.Body.String())
	}
	var probeResp struct {
		RelayID string `json:"relayId"`
		Stats   struct {
			Diagnosis string `json:"diagnosis"`
		} `json:"stats"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &probeResp)
	if probeResp.RelayID != created.ID || probeResp.Stats.Diagnosis != relay.DiagRelayDisabled {
		t.Fatalf("unexpected probe response for disabled relay: %+v", probeResp)
	}

	// Probe nonexistent relay -> 404
	rr = doReq(srv, http.MethodPost, "/api/relays/nonexistent-id/probe", remote, nil, cookies)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent relay probe, got %d", rr.Code)
	}

	// Monitoring health endpoint: unauthenticated -> 401, authenticated -> 200 with sides
	rr = doReq(srv, http.MethodGet, "/api/monitoring/health?range=24h", remote, nil, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated monitoring health, got %d", rr.Code)
	}
	rr = doReq(srv, http.MethodGet, "/api/monitoring/health?range=24h", remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/monitoring/health failed: %d %s", rr.Code, rr.Body.String())
	}
	var monResp struct {
		Range string `json:"range"`
		Sides []struct {
			RelayID string `json:"relayId"`
			Side    string `json:"side"`
		} `json:"sides"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &monResp)
	if monResp.Range != "24h" || len(monResp.Sides) != 2 {
		t.Fatalf("unexpected monitoring response: %+v", monResp)
	}

	rr = doReq(srv, http.MethodDelete, "/api/relays/"+created.ID, remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("DELETE /api/relays failed: %d", rr.Code)
	}

	// 7. Reconcile relays (backup restore)
	rr = doReq(srv, http.MethodPost, "/api/relays/reconcile", remote, map[string]any{
		"relays": []map[string]any{
			{"id": "restored-1", "portA": 52010, "portB": 52110, "enabled": true},
		},
	}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/relays/reconcile failed: %d %s", rr.Code, rr.Body.String())
	}

	// 8. Logout -> TOTP replay must fail -> Recovery code login must succeed!
	rr = doReq(srv, http.MethodPost, "/api/auth/logout", remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", rr.Code)
	}

	// Replay exact same TOTP code used in setup -> rejected!
	rr = doReq(srv, http.MethodPost, "/api/auth/login", remote, map[string]any{
		"username": "habib",
		"password": "StrongAdminPass!2026",
		"totpCode": code,
	}, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed TOTP code, got %d", rr.Code)
	}

	// Login with single-use recovery code -> 200 OK
	rr = doReq(srv, http.MethodPost, "/api/auth/login", remote, map[string]any{
		"username":     "habib",
		"password":     "StrongAdminPass!2026",
		"recoveryCode": compResp.RecoveryCodes[0],
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 with recovery code, got %d %s", rr.Code, rr.Body.String())
	}
	// Reusing the same recovery code must fail!
	rr = doReq(srv, http.MethodPost, "/api/auth/login", remote, map[string]any{
		"username":     "habib",
		"password":     "StrongAdminPass!2026",
		"recoveryCode": compResp.RecoveryCodes[0],
	}, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when reusing consumed recovery code, got %d", rr.Code)
	}
}

func TestVPSHubModeSetupSyncAndSwitchBackToZeroKnowledge(t *testing.T) {
	srv, st, _ := newTestServer(t, nil)
	hubEng := hub.NewEngine()
	t.Cleanup(func() { hubEng.Stop() })
	srv.SetHubEngine(hubEng)

	remote := "203.0.113.20:44444"

	rr := doReq(srv, http.MethodPost, "/api/setup/init", remote, map[string]string{"username": "admin"}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("setup/init failed: %d", rr.Code)
	}
	var initResp struct {
		SetupToken string `json:"setupToken"`
		TOTPSecret string `json:"totpSecret"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	code, _ := crypto.GenerateTOTPCode(initResp.TOTPSecret, time.Now())

	// Complete setup directly in vps_hub mode
	rr = doReq(srv, http.MethodPost, "/api/setup/complete", remote, map[string]any{
		"setupToken":       initResp.SetupToken,
		"username":         "admin",
		"password":         "StrongAdminPass!2026",
		"totpCode":         code,
		"architectureMode": "vps_hub",
		"hubListenPort":    52050,
		"vpnCidr":          "10.100.0.0/24",
		"initialVault": map[string]any{
			"ciphertext": "ZW5jcnlwdGVk",
			"iv":         "MTIzNDU2Nzg5MDEy",
			"salt":       "c2FsdA==",
			"iterations": 600000,
		},
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup/complete vps_hub failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies := rr.Result().Cookies()

	var setupOut struct {
		ArchitectureMode string `json:"architectureMode"`
		Hub              struct {
			PublicKey  string `json:"publicKey"`
			ListenPort int    `json:"listenPort"`
			HubIP      string `json:"hubIp"`
		} `json:"hub"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &setupOut)
	if setupOut.ArchitectureMode != "vps_hub" || setupOut.Hub.PublicKey == "" || setupOut.Hub.ListenPort != 52050 {
		t.Fatalf("unexpected vps_hub setup response: %+v", setupOut)
	}

	// Sync 1 peer + ACL to VPS Hub
	_, peerPub, _ := hub.GenerateKeypair()
	rr = doReq(srv, http.MethodPut, "/api/hub/sync", remote, map[string]any{
		"vpnCidr":    "10.100.0.0/24",
		"enforceAcl": true,
		"peers": []map[string]any{
			{"nodeId": "n1", "publicKey": peerPub, "allowedIps": []string{"10.100.0.1/32", "192.168.0.0/23"}},
		},
		"aclRules": []map[string]any{
			{"srcCidrs": []string{"10.100.0.2/32"}, "dstCidrs": []string{"192.168.0.111/32"}},
		},
	}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/hub/sync failed: %d %s", rr.Code, rr.Body.String())
	}
	var syncOut struct {
		Hub struct {
			Running   bool `json:"running"`
			PeerCount int  `json:"peerCount"`
		} `json:"hub"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &syncOut)
	if !syncOut.Hub.Running || syncOut.Hub.PeerCount != 1 {
		t.Fatalf("unexpected hub sync status: %+v", syncOut)
	}

	// GET /api/hub/flows succeeds in vps_hub mode
	rr = doReq(srv, http.MethodGet, "/api/hub/flows?range=24h", remote, nil, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/hub/flows failed in vps_hub mode: %d %s", rr.Code, rr.Body.String())
	}

	// Switch back to zero_knowledge -> must stop hub, clear hub keys from SQLite, and reject hub endpoints with 409
	rr = doReq(srv, http.MethodPost, "/api/system/mode", remote, map[string]any{"mode": "zero_knowledge"}, cookies)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/system/mode failed: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := st.GetVPSHubState(); err != store.ErrNotFound {
		t.Fatalf("expected vps_hub_state cleared in zero_knowledge mode, got err=%v", err)
	}
	rr = doReq(srv, http.MethodPut, "/api/hub/sync", remote, map[string]any{"peers": []any{}}, cookies)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on /api/hub/sync in zero_knowledge mode, got %d", rr.Code)
	}
	rr = doReq(srv, http.MethodGet, "/api/hub/flows?range=24h", remote, nil, cookies)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 on /api/hub/flows in zero_knowledge mode, got %d", rr.Code)
	}
}

func TestPersistentSessionSurvivesRestartAndPolicyControls(t *testing.T) {
	srv, st, eng := newTestServer(t, nil)
	remote := "203.0.113.30:45678"

	rr := doReq(srv, http.MethodPost, "/api/setup/init", remote, map[string]string{"username": "admin"}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("setup/init failed: %d", rr.Code)
	}
	var initResp struct {
		SetupToken string `json:"setupToken"`
		TOTPSecret string `json:"totpSecret"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &initResp)
	code, _ := crypto.GenerateTOTPCode(initResp.TOTPSecret, time.Now())

	rr = doReq(srv, http.MethodPost, "/api/setup/complete", remote, map[string]any{
		"setupToken": initResp.SetupToken,
		"username":   "admin",
		"password":   "StrongAdminPass!2026",
		"totpCode":   code,
		"initialVault": map[string]any{
			"ciphertext": "ZW5jcnlwdGVk",
			"iv":         "MTIzNDU2Nzg5MDEy",
			"salt":       "c2FsdA==",
			"iterations": 600000,
		},
	}, nil)
	if rr.Code != http.StatusCreated {
		t.Fatalf("setup/complete failed: %d %s", rr.Code, rr.Body.String())
	}
	var setupOut struct {
		RecoveryCodes []string `json:"recoveryCodes"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &setupOut)

	// Login #1 with explicit 2-hour session duration
	rr = doReq(srv, http.MethodPost, "/api/auth/login", remote, map[string]any{
		"username":           "admin",
		"password":           "StrongAdminPass!2026",
		"recoveryCode":       setupOut.RecoveryCodes[0],
		"sessionDurationSec": 7200,
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("login #1 failed: %d %s", rr.Code, rr.Body.String())
	}
	cookies1 := rr.Result().Cookies()
	if len(cookies1) == 0 {
		t.Fatalf("expected session cookie on login")
	}
	if cookies1[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected SameSiteLaxMode, got %v", cookies1[0].SameSite)
	}
	if cookies1[0].MaxAge < 7100 || cookies1[0].MaxAge > 7200 {
		t.Fatalf("expected MaxAge around 7200, got %d", cookies1[0].MaxAge)
	}

	// Simulate VPS restart: construct a brand new Server sharing the same SQLite store
	fakeDist := fstest.MapFS{
		"web/dist/index.html": {Data: []byte("<html><head></head><body>OK</body></html>")},
	}
	cfg := &config.Config{
		ListenAddr:     ":8443",
		DataDir:        t.TempDir(),
		BlockLocalhost: true,
		RelayBindIP:    "127.0.0.1",
		RelayPortMin:   52000,
		RelayPortMax:   52200,
	}
	restartedSrv, err := NewServer(cfg, st, eng, fakeDist, "AABBCCDD")
	if err != nil {
		t.Fatalf("NewServer restart failed: %v", err)
	}

	rr = doReq(restartedSrv, http.MethodGet, "/api/status", remote, nil, cookies1)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/status after restart failed: %d", rr.Code)
	}
	var stOut struct {
		Authenticated bool `json:"authenticated"`
		Session       struct {
			ExpiresAt    string `json:"expiresAt"`
			RemainingSec int64  `json:"remainingSec"`
			ActiveCount  int    `json:"activeCount"`
		} `json:"session"`
		SessionPolicy struct {
			DefaultMaxTTLSec int64 `json:"defaultMaxTtlSec"`
		} `json:"sessionPolicy"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &stOut)
	if !stOut.Authenticated || stOut.Session.ExpiresAt == "" || stOut.Session.RemainingSec <= 0 {
		t.Fatalf("expected authenticated session surviving restart, got %+v", stOut)
	}
	if stOut.SessionPolicy.DefaultMaxTTLSec != store.DefaultSessionMaxTTLSec {
		t.Fatalf("unexpected default session policy: %+v", stOut.SessionPolicy)
	}

	// Update session policy (valid + invalid)
	rr = doReq(restartedSrv, http.MethodPut, "/api/security/session-policy", remote, map[string]any{
		"defaultMaxTtlSec": 60,
		"idleTtlSec":       0,
	}, cookies1)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid session policy, got %d", rr.Code)
	}
	rr = doReq(restartedSrv, http.MethodPut, "/api/security/session-policy", remote, map[string]any{
		"defaultMaxTtlSec": 7 * 86400,
		"idleTtlSec":       3600,
	}, cookies1)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid session policy, got %d %s", rr.Code, rr.Body.String())
	}

	// Login #2 so we can test revoke-others
	rr = doReq(restartedSrv, http.MethodPost, "/api/auth/login", remote, map[string]any{
		"username":     "admin",
		"password":     "StrongAdminPass!2026",
		"recoveryCode": setupOut.RecoveryCodes[1],
	}, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("login #2 failed: %d", rr.Code)
	}
	cookies2 := rr.Result().Cookies()

	// Revoke others from session #1 -> session #2 must fail with 401
	rr = doReq(restartedSrv, http.MethodPost, "/api/auth/sessions/revoke-others", remote, nil, cookies1)
	if rr.Code != http.StatusOK {
		t.Fatalf("revoke-others failed: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(restartedSrv, http.MethodGet, "/api/vault", remote, nil, cookies2)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked session #2, got %d", rr.Code)
	}
	rr = doReq(restartedSrv, http.MethodGet, "/api/vault", remote, nil, cookies1)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for kept session #1, got %d", rr.Code)
	}

	// Expired session inserted directly into SQLite must be rejected and pruned
	expTok := "expired-raw-token-for-test"
	expHash := hashSessionToken(expTok)
	past := time.Now().Unix() - 120
	_ = st.CreateSession(store.SessionRecord{
		TokenHash: expHash, Username: "admin", CreatedAt: past - 3600, LastSeen: past, ExpiresAt: past,
	})
	rr = doReq(restartedSrv, http.MethodGet, "/api/status", remote, nil, []*http.Cookie{
		{Name: sessionCookieName, Value: expTok},
	})
	var expOut struct {
		Authenticated bool `json:"authenticated"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &expOut)
	if expOut.Authenticated {
		t.Fatalf("expected expired session rejected")
	}
	if _, err := st.GetSession(expHash); err != store.ErrNotFound {
		t.Fatalf("expected expired session pruned from DB, got err=%v", err)
	}

	// Logout on restartedSrv invalidates cookie even on another fresh Server instance
	rr = doReq(restartedSrv, http.MethodPost, "/api/auth/logout", remote, nil, cookies1)
	if rr.Code != http.StatusOK {
		t.Fatalf("logout failed: %d", rr.Code)
	}
	restartedSrv2, _ := NewServer(cfg, st, eng, fakeDist, "AABBCCDD")
	rr = doReq(restartedSrv2, http.MethodGet, "/api/vault", remote, nil, cookies1)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout on fresh server, got %d", rr.Code)
	}
}
