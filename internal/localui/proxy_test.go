package localui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLocalMikroTikAPIOriginGuardAndTestEndpoint(t *testing.T) {
	// Mock RouterOS v7 REST server
	ros := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/system/identity":
			_, _ = w.Write([]byte(`{"name":"MikroTik-Lab"}`))
		case "/rest/system/resource":
			_, _ = w.Write([]byte(`{"version":"7.15","board-name":"CHR"}`))
		case "/rest/interface/wireguard":
			_, _ = w.Write([]byte(`[{"name":"wg-pusat"}]`))
		case "/rest/interface/wireguard/peers":
			_, _ = w.Write([]byte(`[]`))
		case "/rest/ip/firewall/connection":
			_, _ = w.Write([]byte(`[{"protocol":"tcp","src-address":"10.100.0.2:50001","dst-address":"192.168.0.111:443","orig-bytes":"100","repl-bytes":"500","orig-packets":"1","repl-packets":"2","seen-reply":"true"}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ros.Close()

	fakeDist := fstest.MapFS{
		"web/dist/index.html": {Data: []byte("<html><head></head><body>OK</body></html>")},
	}
	h, err := NewHandler(Options{
		ListenAddr: "127.0.0.1:8787",
		RemoteURL:  "https://203.0.113.10:8443",
	}, fakeDist)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	body, _ := json.Marshal(map[string]any{
		"url":      ros.URL,
		"username": "admin",
		"password": "pw",
	})

	// 1. Cross-origin request from external website must be rejected with 403
	reqBad := httptest.NewRequest(http.MethodPost, "/local-api/mikrotik/test", bytes.NewReader(body))
	reqBad.Header.Set("Origin", "https://evil.example.com")
	rrBad := httptest.NewRecorder()
	h.ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin local-api call, got %d", rrBad.Code)
	}

	// 2. Loopback origin request succeeds locally without touching upstream VPS
	reqOK := httptest.NewRequest(http.MethodPost, "/local-api/mikrotik/test", bytes.NewReader(body))
	reqOK.Header.Set("Origin", "http://127.0.0.1:8787")
	rrOK := httptest.NewRecorder()
	h.ServeHTTP(rrOK, reqOK)
	if rrOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for loopback local-api call, got %d %s", rrOK.Code, rrOK.Body.String())
	}
	var res struct {
		OK       bool   `json:"ok"`
		Identity string `json:"identity"`
	}
	_ = json.Unmarshal(rrOK.Body.Bytes(), &res)
	if !res.OK || res.Identity != "MikroTik-Lab" {
		t.Fatalf("unexpected local test response: %+v", res)
	}

	// 3. /local-api/mikrotik/connections works via loopback and enforces origin guard
	connBody, _ := json.Marshal(map[string]any{
		"target":             map[string]any{"url": ros.URL, "username": "admin", "password": "pw"},
		"filterCidrs":        []string{"10.100.0.0/24"},
		"aggregateByService": true,
	})
	reqConn := httptest.NewRequest(http.MethodPost, "/local-api/mikrotik/connections", bytes.NewReader(connBody))
	reqConn.Header.Set("Origin", "http://127.0.0.1:8787")
	rrConn := httptest.NewRecorder()
	h.ServeHTTP(rrConn, reqConn)
	if rrConn.Code != http.StatusOK {
		t.Fatalf("expected 200 for local connections endpoint, got %d %s", rrConn.Code, rrConn.Body.String())
	}
	var connRes struct {
		MatchedCount int `json:"matchedCount"`
	}
	_ = json.Unmarshal(rrConn.Body.Bytes(), &connRes)
	if connRes.MatchedCount != 1 {
		t.Fatalf("expected matchedCount=1, got %+v", connRes)
	}

	reqConnBad := httptest.NewRequest(http.MethodPost, "/local-api/mikrotik/connections", bytes.NewReader(connBody))
	reqConnBad.Header.Set("Origin", "https://attacker.example")
	rrConnBad := httptest.NewRecorder()
	h.ServeHTTP(rrConnBad, reqConnBad)
	if rrConnBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin connections call, got %d", rrConnBad.Code)
	}
}

func TestRewriteLoopbackCookiePreservesExpiryAndSameSite(t *testing.T) {
	raw := "wgp_session=abc; Path=/p-secret/; Expires=Fri, 25 Dec 2026 08:00:00 GMT; Max-Age=86400; HttpOnly; Secure; SameSite=Lax"
	got := rewriteLoopbackCookie(raw)

	if strings.Contains(strings.ToLower(got), "; secure") {
		t.Fatalf("expected Secure attribute stripped, got %q", got)
	}
	for _, want := range []string{
		"wgp_session=abc",
		"Path=/",
		"Expires=Fri, 25 Dec 2026 08:00:00 GMT",
		"Max-Age=86400",
		"HttpOnly",
		"SameSite=Lax",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in rewritten cookie %q", want, got)
		}
	}
}
