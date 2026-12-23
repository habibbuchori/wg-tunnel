package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	wgpanel "wg-panel"
	"wg-panel/internal/api"
	"wg-panel/internal/config"
	"wg-panel/internal/crypto"
	"wg-panel/internal/hub"
	"wg-panel/internal/localui"
	"wg-panel/internal/relay"
	"wg-panel/internal/store"
)

var appVersion = "1.0.0"

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	if len(os.Args) < 2 {
		runServe(nil)
		return
	}

	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "local-ui":
		runLocalUI(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("wg-panel %s (Zero-Knowledge Blind UDP Relay WireGuard Panel)\n", appVersion)
	case "help", "-h", "--help":
		printUsage()
	default:
		if strings.HasPrefix(os.Args[1], "-") {
			runServe(os.Args[1:])
			return
		}
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`WG-Panel — Zero-Knowledge Blind UDP Relay WireGuard Panel

Usage:
  wg-panel serve [--env-file path]            Start VPS HTTPS management server + Blind UDP Relay
  wg-panel local-ui --remote <https-url>      Start Local Offline UI on 127.0.0.1 (anti-VPS-tampering)
  wg-panel version                            Print version information

Local Offline UI Flags:
  --listen <addr>        Loopback address (default: 127.0.0.1:8787)
  --remote <https-url>   VPS API URL, e.g. https://203.0.113.10:8443 or https://203.0.113.10:8443/secret
  --pin-sha256 <hex>     Recommended: 64-hex SHA-256 fingerprint of VPS TLS certificate
  --client-cert <path>   Optional mTLS client certificate
  --client-key <path>    Optional mTLS client private key`)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	envFile := fs.String("env-file", "", "Optional .env file path")
	_ = fs.Parse(args)

	cfg, err := config.LoadFromEnv(*envFile)
	if err != nil {
		log.Fatalf("Configuration error: %v", err)
	}

	tlsCfg, fingerprint, err := crypto.EnsureTLSConfig(cfg.TLSCert, cfg.TLSKey, cfg.DataDir, cfg.TLSHosts, cfg.MTLSCACert)
	if err != nil {
		log.Fatalf("TLS initialization error: %v", err)
	}

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatalf("Database initialization error: %v", err)
	}
	defer st.Close()

	eng := relay.NewEngine(cfg.RelayBindIP)
	defer eng.Shutdown()

	hubEng := hub.NewEngine()
	hubEng.SetStore(st)
	defer hubEng.Stop()

	mon := relay.NewHealthMonitor(eng, st)
	defer mon.Stop()

	archMode, _ := st.GetArchitectureMode()
	activeCount := 0
	hubListeningPort := 0

	if archMode == "vps_hub" {
		if hubState, err := st.GetVPSHubState(); err == nil && hubState.Enabled {
			privKey := hubState.PrivateKeyEnc
			if len(cfg.ServerKey) == 32 && strings.HasPrefix(privKey, "enc:v1:") {
				if raw, dErr := crypto.DecryptAtRest(cfg.ServerKey, privKey); dErr == nil {
					privKey = string(raw)
				} else {
					log.Printf("WARNING: failed to decrypt VPS Hub private key: %v", dErr)
					privKey = ""
				}
			}
			var savedCfg struct {
				EnforceACL bool             `json:"enforceAcl"`
				Peers      []hub.PeerConfig `json:"peers"`
				ACLRules   []hub.ACLRule    `json:"aclRules"`
			}
			_ = json.Unmarshal([]byte(hubState.ConfigJSON), &savedCfg)
			if privKey != "" {
				if err := hubEng.Start(hub.HubRuntimeConfig{
					Enabled:    true,
					ListenPort: hubState.ListenPort,
					HubIP:      hubState.HubIP,
					VPNCidr:    hubState.VPNCidr,
					PrivateKey: privKey,
					PublicKey:  hubState.PublicKey,
					EnforceACL: savedCfg.EnforceACL,
					Peers:      savedCfg.Peers,
					ACLRules:   savedCfg.ACLRules,
				}); err != nil {
					log.Printf("WARNING: failed to start VPS WireGuard Hub on UDP %d: %v", hubState.ListenPort, err)
				} else {
					hubListeningPort = hubState.ListenPort
				}
			}
		}
	} else {
		// Restore enabled opaque relays into the Blind UDP Relay Engine on boot
		relays, err := st.ListRelays()
		if err != nil {
			log.Fatalf("Failed to load relays: %v", err)
		}
		for _, r := range relays {
			if !r.Enabled {
				continue
			}
			if err := eng.StartTunnel(relay.TunnelConfig{
				ID:      r.ID,
				PortA:   r.PortA,
				PortB:   r.PortB,
				Enabled: r.Enabled,
				MaxBps:  r.MaxBps,
			}); err != nil {
				log.Printf("WARNING: failed to start relay %s (%d<->%d): %v", r.ID, r.PortA, r.PortB, err)
				continue
			}
			activeCount++
		}
	}

	mon.Start()

	apiSrv, err := api.NewServer(cfg, st, eng, wgpanel.WebDistFS, fingerprint)
	if err != nil {
		log.Fatalf("Failed to build API server: %v", err)
	}
	apiSrv.SetHealthMonitor(mon)
	apiSrv.SetHubEngine(hubEng)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", cfg.ListenAddr, err)
	}

	log.Printf("=================================================================")
	log.Printf("WG-Panel v%s started (Mode: %s)", appVersion, archMode)
	log.Printf("HTTPS Listen      : %s", cfg.ListenAddr)
	log.Printf("TLS SHA-256 Pin   : %s", fingerprint)
	if archMode == "vps_hub" {
		log.Printf("VPS WireGuard Hub : UDP :%d (userspace wireguard-go)", hubListeningPort)
	} else {
		log.Printf("Relay UDP Range   : %s:%d-%d (active relays: %d)", cfg.RelayBindIP, cfg.RelayPortMin, cfg.RelayPortMax, activeCount)
	}
	log.Printf("Block Localhost   : %v | IP Allowlist: %d rules | API-Only: %v", cfg.BlockLocalhost, len(cfg.IPAllowlist), cfg.APIOnly)
	log.Printf("Secret Path Active: %v | mTLS Active: %v", cfg.SecretPath != "", cfg.MTLSCACert != "")
	if archMode == "zero_knowledge" {
		log.Printf("Zero-Knowledge    : 0 WireGuard keys stored on VPS")
	}
	log.Printf("=================================================================")

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpServer.ServeTLS(ln, "", "")
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %v — shutting down cleanly...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		mon.Stop()
		hubEng.Stop()
		eng.Shutdown()
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("HTTPS server error: %v", err)
		}
	}
}

func runLocalUI(args []string) {
	fs := flag.NewFlagSet("local-ui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8787", "Local loopback listen address")
	remote := fs.String("remote", "", "Remote VPS HTTPS URL (required)")
	pin := fs.String("pin-sha256", "", "Expected SHA-256 fingerprint of VPS TLS certificate")
	clientCert := fs.String("client-cert", "", "Optional mTLS client certificate path")
	clientKey := fs.String("client-key", "", "Optional mTLS client private key path")
	_ = fs.Parse(args)

	if strings.TrimSpace(*remote) == "" {
		log.Fatal("--remote is required (e.g. --remote https://203.0.113.10:8443)")
	}

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatalf("Invalid --listen address %q: %v", *listen, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		log.Fatalf("Refusing to bind local-ui on non-loopback address %q (use 127.0.0.1:<port>)", *listen)
	}

	handler, err := localui.NewHandler(localui.Options{
		ListenAddr: *listen,
		RemoteURL:  *remote,
		PinSHA256:  *pin,
		ClientCert: *clientCert,
		ClientKey:  *clientKey,
	}, wgpanel.WebDistFS)
	if err != nil {
		log.Fatalf("Local UI initialization error: %v", err)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Printf("=================================================================")
	log.Printf("WG-Panel Local Offline UI v%s", appVersion)
	log.Printf("Open in browser : http://%s", *listen)
	log.Printf("Upstream VPS    : %s", *remote)
	log.Printf("TLS Pin Active  : %v", strings.TrimSpace(*pin) != "")
	log.Printf("Mode            : 100%% local immutable UI (zero HTML/JS loaded from VPS)")
	log.Printf("=================================================================")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %v — stopping local-ui...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("Local UI server error: %v", err)
		}
	}
}
