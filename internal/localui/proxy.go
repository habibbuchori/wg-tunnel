package localui

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"wg-panel/internal/mikrotik"
)

// Options configures the Local Offline UI proxy run on the admin's own PC/laptop.
type Options struct {
	ListenAddr string // Must be loopback (default 127.0.0.1:8787)
	RemoteURL  string // e.g. https://203.0.113.10:8443 or https://203.0.113.10:8443/secret
	PinSHA256  string // Optional uppercase/lowercase hex SHA-256 fingerprint of VPS leaf cert
	ClientCert string // Optional mTLS client cert
	ClientKey  string // Optional mTLS client key
}

// NewHandler builds a local HTTP handler that serves the immutable embedded frontend
// directly from the local binary (never trusting HTML/JS from the VPS) and proxies
// /api/* calls to RemoteURL over pinned TLS.
func NewHandler(opts Options, embeddedDist fs.FS) (http.Handler, error) {
	parsed, err := url.Parse(strings.TrimRight(opts.RemoteURL, "/"))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Errorf("remote URL must be a valid https:// URL (got %q)", opts.RemoteURL)
	}

	subFS, err := fs.Sub(embeddedDist, "web/dist")
	if err != nil {
		return nil, fmt.Errorf("sub web/dist fs: %w", err)
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	pinHex := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(opts.PinSHA256), ":", ""))
	if pinHex != "" {
		if len(pinHex) != 64 {
			return nil, errors.New("--pin-sha256 must be a 64-character SHA-256 hex fingerprint")
		}
		// Self-signed certs are verified strictly by pinning the exact leaf certificate SHA-256.
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate presented by VPS")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			got := strings.ToUpper(hex.EncodeToString(sum[:]))
			if subtle.ConstantTimeCompare([]byte(got), []byte(pinHex)) != 1 {
				return fmt.Errorf("TLS certificate fingerprint mismatch! expected=%s got=%s", pinHex, got)
			}
			return nil
		}
	}

	if opts.ClientCert != "" || opts.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(opts.ClientCert, opts.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("load mTLS client keypair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	remoteBasePath := strings.TrimRight(parsed.Path, "/")
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Director: func(req *http.Request) {
			req.URL.Scheme = parsed.Scheme
			req.URL.Host = parsed.Host
			req.URL.Path = remoteBasePath + req.URL.Path
			req.Host = parsed.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			// Strip ONLY the "Secure" attribute and rewrite Path=/ on loopback HTTP responses
			// so the local browser at http://127.0.0.1:<port> can send the HttpOnly session cookie
			// back to this local proxy (while the proxy-to-VPS leg remains 100% TLS 1.3 pinned).
			cookies := resp.Header.Values("Set-Cookie")
			if len(cookies) > 0 {
				resp.Header.Del("Set-Cookie")
				for _, c := range cookies {
					rewritten := rewriteLoopbackCookie(c)
					resp.Header.Add("Set-Cookie", rewritten)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, `{"error":%q}`, "upstream VPS error: "+err.Error())
		},
	}

	fileSrv := http.FileServer(http.FS(subFS))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/local-api/mikrotik/") {
			handleLocalMikroTikAPI(w, r)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			proxy.ServeHTTP(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(r.URL.Path, "/")
		if cleanPath == "" || cleanPath == "index.html" {
			serveLocalIndex(w, subFS, opts.RemoteURL, pinHex != "")
			return
		}

		if f, err := subFS.Open(cleanPath); err == nil {
			stat, sErr := f.Stat()
			_ = f.Close()
			if sErr == nil && !stat.IsDir() {
				fileSrv.ServeHTTP(w, r)
				return
			}
		}

		serveLocalIndex(w, subFS, opts.RemoteURL, pinHex != "")
	}), nil
}

func serveLocalIndex(w http.ResponseWriter, subFS fs.FS, remoteURL string, pinned bool) {
	raw, err := fs.ReadFile(subFS, "index.html")
	if err != nil {
		http.Error(w, "Local embedded UI unavailable", http.StatusInternalServerError)
		return
	}
	pinStr := "false"
	if pinned {
		pinStr = "true"
	}
	esc := strings.NewReplacer(`&`, `&amp;`, `"`, `&quot;`, `<`, `&lt;`, `>`, `&gt;`)
	meta := fmt.Sprintf(
		`<meta name="wgp-base" content="" /><meta name="wgp-mode" content="local-ui" /><meta name="wgp-remote" content="%s" /><meta name="wgp-pinned" content="%s" />`,
		esc.Replace(remoteURL), pinStr,
	)
	html := strings.Replace(string(raw), "</head>", "  "+meta+"\n  </head>", 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, html)
}

func rewriteLoopbackCookie(raw string) string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for i, part := range parts {
		trimmed := strings.TrimSpace(part)
		if i > 0 {
			lower := strings.ToLower(trimmed)
			if lower == "secure" {
				continue
			}
			if strings.HasPrefix(lower, "path=") {
				out = append(out, "Path=/")
				continue
			}
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, "; ")
}

func isLoopbackOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func writeLocalJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func handleLocalMikroTikAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !isLoopbackOrigin(r.Header.Get("Origin")) {
		writeLocalJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin access to local-api forbidden"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 2*1024*1024)
	defer r.Body.Close()

	switch r.URL.Path {
	case "/local-api/mikrotik/test":
		var target mikrotik.TargetConfig
		if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
			writeLocalJSON(w, http.StatusBadRequest, map[string]string{"error": "payload JSON tidak valid"})
			return
		}
		res, err := mikrotik.TestConnection(r.Context(), target)
		if err != nil {
			writeLocalJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeLocalJSON(w, http.StatusOK, res)

	case "/local-api/mikrotik/sync":
		var req mikrotik.SyncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeLocalJSON(w, http.StatusBadRequest, map[string]string{"error": "payload sync JSON tidak valid"})
			return
		}
		res, err := mikrotik.SyncNode(r.Context(), req)
		if err != nil {
			writeLocalJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeLocalJSON(w, http.StatusOK, res)

	case "/local-api/mikrotik/connections":
		var req mikrotik.ConnectionsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeLocalJSON(w, http.StatusBadRequest, map[string]string{"error": "payload connections JSON tidak valid"})
			return
		}
		res, err := mikrotik.FetchConnections(r.Context(), req)
		if err != nil {
			writeLocalJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeLocalJSON(w, http.StatusOK, res)

	default:
		writeLocalJSON(w, http.StatusNotFound, map[string]string{"error": "local endpoint not found"})
	}
}
