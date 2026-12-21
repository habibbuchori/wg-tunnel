package config

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration for the WG-Panel VPS server.
type Config struct {
	ListenAddr     string
	DataDir        string
	TLSCert        string
	TLSKey         string
	TLSHosts       []string
	MTLSCACert     string
	BlockLocalhost bool
	IPAllowlist    []*net.IPNet
	TrustProxy     bool
	SecretPath     string
	APIOnly        bool
	RelayBindIP    string
	RelayPortMin   int
	RelayPortMax   int
	ServerKey      []byte // Optional 32-byte key for encrypting TOTP secret at rest
}

// LoadFromEnv loads configuration from process environment variables.
// If envFile is non-empty, key=value pairs from that file are loaded only when
// not already set in the environment.
func LoadFromEnv(envFile string) (*Config, error) {
	if envFile != "" {
		if err := loadEnvFile(envFile); err != nil {
			return nil, fmt.Errorf("load env file: %w", err)
		}
	}

	cfg := &Config{
		ListenAddr:     envStr("WGP_LISTEN_ADDR", ":8443"),
		DataDir:        envStr("WGP_DATA_DIR", "./data"),
		TLSCert:        strings.TrimSpace(os.Getenv("WGP_TLS_CERT")),
		TLSKey:         strings.TrimSpace(os.Getenv("WGP_TLS_KEY")),
		MTLSCACert:     strings.TrimSpace(os.Getenv("WGP_MTLS_CA_CERT")),
		BlockLocalhost: envBool("WGP_BLOCK_LOCALHOST", true),
		TrustProxy:     envBool("WGP_TRUST_PROXY", false),
		APIOnly:        envBool("WGP_API_ONLY", false),
		RelayBindIP:    envStr("WGP_RELAY_BIND_IP", "0.0.0.0"),
		RelayPortMin:   envInt("WGP_RELAY_PORT_MIN", 40000),
		RelayPortMax:   envInt("WGP_RELAY_PORT_MAX", 49999),
	}

	if hostsRaw := strings.TrimSpace(os.Getenv("WGP_TLS_HOSTS")); hostsRaw != "" {
		for _, h := range strings.Split(hostsRaw, ",") {
			h = strings.TrimSpace(h)
			if h != "" {
				cfg.TLSHosts = append(cfg.TLSHosts, h)
			}
		}
	}

	if allowRaw := strings.TrimSpace(os.Getenv("WGP_IP_ALLOWLIST")); allowRaw != "" {
		nets, err := parseIPAllowlist(allowRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid WGP_IP_ALLOWLIST: %w", err)
		}
		cfg.IPAllowlist = nets
	}

	secretPath, err := normalizeSecretPath(os.Getenv("WGP_SECRET_PATH"))
	if err != nil {
		return nil, fmt.Errorf("invalid WGP_SECRET_PATH: %w", err)
	}
	cfg.SecretPath = secretPath

	if serverKeyHex := strings.TrimSpace(os.Getenv("WGP_SERVER_KEY")); serverKeyHex != "" {
		b, err := hex.DecodeString(serverKeyHex)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("WGP_SERVER_KEY must be exactly 64 hex characters (32 bytes)")
		}
		cfg.ServerKey = b
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate ensures all configured values are safe and coherent.
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("WGP_LISTEN_ADDR cannot be empty")
	}
	if c.DataDir == "" {
		return fmt.Errorf("WGP_DATA_DIR cannot be empty")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("WGP_TLS_CERT and WGP_TLS_KEY must both be set or both empty")
	}
	if c.RelayPortMin < 1024 || c.RelayPortMax > 65535 {
		return fmt.Errorf("relay port range must be within 1024..65535")
	}
	if c.RelayPortMax-c.RelayPortMin < 10 {
		return fmt.Errorf("relay port range must contain at least 10 ports")
	}
	if net.ParseIP(c.RelayBindIP) == nil {
		return fmt.Errorf("invalid WGP_RELAY_BIND_IP: %q", c.RelayBindIP)
	}
	return nil
}

func envStr(key, def string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	return v
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func parseIPAllowlist(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, cidr, err := net.ParseCIDR(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", entry, err)
			}
			out = append(out, cidr)
		} else {
			ip := net.ParseIP(entry)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP %q", entry)
			}
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				bits = 32
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out, nil
}

func normalizeSecretPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" {
		return "", nil
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n?#") {
		return "", fmt.Errorf("contains forbidden characters")
	}
	return p, nil
}

func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	return scanner.Err()
}
