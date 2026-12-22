package localui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
}
