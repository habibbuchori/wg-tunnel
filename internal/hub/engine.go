package hub

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"wg-panel/internal/store"
)

const (
	hubPeerConnectedWindow = 180 * time.Second
	flowFlushInterval      = 60 * time.Second
	flowPruneInterval      = time.Hour
)

// PeerConfig describes one WireGuard peer attached to the VPS Hub.
type PeerConfig struct {
	NodeID       string   `json:"nodeId"`
	Name         string   `json:"name,omitempty"`
	PublicKey    string   `json:"publicKey"`
	PresharedKey string   `json:"presharedKey,omitempty"`
	AllowedIPs   []string `json:"allowedIps"`
	KeepaliveSec int      `json:"keepaliveSec,omitempty"`
}

// HubRuntimeConfig is the complete runtime configuration for the userspace VPS WireGuard Hub.
type HubRuntimeConfig struct {
	Enabled    bool         `json:"enabled"`
	ListenPort int          `json:"listenPort"`
	HubIP      string       `json:"hubIp"`
	VPNCidr    string       `json:"vpnCidr"`
	PrivateKey string       `json:"privateKey,omitempty"`
	PublicKey  string       `json:"publicKey"`
	EnforceACL bool         `json:"enforceAcl"`
	Peers      []PeerConfig `json:"peers"`
	ACLRules   []ACLRule    `json:"aclRules"`
}

// PeerStats exposes live per-peer telemetry from wireguard-go without leaking peer IP addresses.
type PeerStats struct {
	PublicKey       string `json:"publicKey"`
	Connected       bool   `json:"connected"`
	HasEndpoint     bool   `json:"hasEndpoint"`
	LastHandshakeAt string `json:"lastHandshakeAt,omitempty"`
	RxBytes         uint64 `json:"rxBytes"`
	TxBytes         uint64 `json:"txBytes"`
}

// HubStatus describes the live status of the VPS WireGuard Hub.
type HubStatus struct {
	Running           bool        `json:"running"`
	ListenPort        int         `json:"listenPort"`
	PublicKey         string      `json:"publicKey"`
	HubIP             string      `json:"hubIp"`
	VPNCidr           string      `json:"vpnCidr"`
	PeerCount         int         `json:"peerCount"`
	ForwardedPackets  uint64      `json:"forwardedPackets"`
	ACLDroppedPackets uint64      `json:"aclDroppedPackets"`
	ICMPReplies       uint64      `json:"icmpReplies"`
	Peers             []PeerStats `json:"peers"`
}

// GenerateKeypair generates a standard Curve25519 WireGuard keypair in base64 format.
func GenerateKeypair() (privB64, pubB64 string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate x25519 key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.Bytes()),
		base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// ComputeDefaultHubIP picks the last usable IPv4 host inside vpnCidr (e.g. 10.100.0.254 for 10.100.0.0/24).
func ComputeDefaultHubIP(vpnCidr string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(vpnCidr))
	if err != nil || !p.Addr().Is4() || p.Bits() >= 31 {
		return "10.100.0.254"
	}
	masked := p.Masked()
	base4 := masked.Addr().As4()
	baseInt := uint32(base4[0])<<24 | uint32(base4[1])<<16 | uint32(base4[2])<<8 | uint32(base4[3])
	hostMask := uint32(1)<<(32-p.Bits()) - 1
	broadcast := baseInt | hostMask
	lastHost := broadcast - 1
	return netip.AddrFrom4([4]byte{
		byte(lastHost >> 24),
		byte(lastHost >> 16),
		byte(lastHost >> 8),
		byte(lastHost),
	}).String()
}

func b64KeyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid 32-byte WireGuard base64 key")
	}
	return hex.EncodeToString(raw), nil
}

func hexKeyToB64(hexStr string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexStr))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid 32-byte WireGuard hex key")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Engine manages a single userspace wireguard-go VPS Hub device.
type Engine struct {
	mu        sync.Mutex
	dev       *device.Device
	tunDev    *memoryRouterTun
	acl       *ACLRouter
	flows     *FlowTracker
	flowStore *store.Store
	cfg       HubRuntimeConfig

	flushStop chan struct{}
	flushDone chan struct{}
}

func NewEngine() *Engine {
	return &Engine{
		flows: NewFlowTracker(),
	}
}

// SetStore attaches SQLite persistence for 24/7 hub IP/port flow buckets.
func (e *Engine) SetStore(st *store.Store) {
	e.mu.Lock()
	e.flowStore = st
	e.mu.Unlock()
}

// FlushFlows persists any buffered IP/port flow buckets immediately.
func (e *Engine) FlushFlows() error {
	e.mu.Lock()
	st := e.flowStore
	ft := e.flows
	e.mu.Unlock()
	if st == nil || ft == nil {
		return nil
	}
	batch := ft.DrainPending()
	if len(batch) == 0 {
		return nil
	}
	return st.UpsertHubFlows(batch)
}

// QueryFlows merges persisted SQLite flow buckets with live unflushed RAM buckets.
func (e *Engine) QueryFlows(rangeRaw string, filter store.HubFlowFilter, now time.Time) (*HubFlowsReport, error) {
	rangeKey, dur := parseFlowRange(rangeRaw)
	nowUnix := now.Unix()
	sinceTs := ((now.Add(-dur).Unix()) / flowBucketGranSec) * flowBucketGranSec

	e.mu.Lock()
	st := e.flowStore
	ft := e.flows
	e.mu.Unlock()

	var persisted []store.HubFlowRecord
	if st != nil {
		var err error
		persisted, err = st.QueryHubFlows(sinceTs, filter)
		if err != nil {
			return nil, err
		}
	}
	var pending []store.HubFlowRecord
	if ft != nil {
		pending = ft.SnapshotPending(sinceTs)
	}

	items := mergeFlowRecords(persisted, pending, filter)
	var totalBytes, totalPackets int64
	blockedCount := 0
	for _, it := range items {
		totalBytes += it.TotalBytes
		totalPackets += it.TotalPackets
		if it.Blocked {
			blockedCount++
		}
	}

	return &HubFlowsReport{
		Range:        rangeKey,
		SinceTS:      sinceTs,
		NowTS:        nowUnix,
		TotalFlows:   len(items),
		BlockedFlows: blockedCount,
		TotalBytes:   totalBytes,
		TotalPackets: totalPackets,
		Flows:        items,
	}, nil
}

func (e *Engine) startFlowFlusherLocked() {
	if e.flushStop != nil {
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	e.flushStop = stopCh
	e.flushDone = doneCh
	go func() {
		defer close(doneCh)
		flushTicker := time.NewTicker(flowFlushInterval)
		pruneTicker := time.NewTicker(flowPruneInterval)
		defer flushTicker.Stop()
		defer pruneTicker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-flushTicker.C:
				if err := e.FlushFlows(); err != nil {
					log.Printf("WARNING: hub flow flush failed: %v", err)
				}
			case now := <-pruneTicker.C:
				e.mu.Lock()
				st := e.flowStore
				e.mu.Unlock()
				if st != nil {
					cutoff := now.Add(-FlowRetentionWindow).Unix()
					if err := st.PruneHubFlows(cutoff); err != nil {
						log.Printf("WARNING: hub flow prune failed: %v", err)
					}
				}
			}
		}
	}()
}

// Start initializes and starts the userspace WireGuard Hub on cfg.ListenPort.
func (e *Engine) Start(cfg HubRuntimeConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.startLocked(cfg)
}

func (e *Engine) startLocked(cfg HubRuntimeConfig) error {
	if !cfg.Enabled {
		e.stopLocked()
		return nil
	}
	if cfg.ListenPort < 1024 || cfg.ListenPort > 65535 {
		return fmt.Errorf("invalid hub listen port %d", cfg.ListenPort)
	}
	if _, err := b64KeyToHex(cfg.PrivateKey); err != nil {
		return fmt.Errorf("invalid hub private key: %w", err)
	}
	hubIP, err := netip.ParseAddr(strings.TrimSpace(cfg.HubIP))
	if err != nil || !hubIP.Is4() {
		hubIP = netip.MustParseAddr(ComputeDefaultHubIP(cfg.VPNCidr))
		cfg.HubIP = hubIP.String()
	}

	// Stop existing device if running
	e.stopLocked()

	if e.flows == nil {
		e.flows = NewFlowTracker()
	}
	acl := NewACLRouter(cfg.EnforceACL, cfg.ACLRules)
	tunDev := newMemoryRouterTun(hubIP, acl, e.flows)
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))

	uapi, err := buildUAPIConfig(cfg, true)
	if err != nil {
		dev.Close()
		_ = tunDev.Close()
		return err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		_ = tunDev.Close()
		return fmt.Errorf("configure wireguard hub: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		_ = tunDev.Close()
		return fmt.Errorf("bring up wireguard hub on UDP %d: %w", cfg.ListenPort, err)
	}

	e.dev = dev
	e.tunDev = tunDev
	e.acl = acl
	e.cfg = cfg
	e.startFlowFlusherLocked()
	return nil
}

// Sync updates peers and ACL rules live without dropping existing WireGuard handshakes
// unless the listen port, private key, or hub IP changed.
func (e *Engine) Sync(cfg HubRuntimeConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !cfg.Enabled {
		e.stopLocked()
		return nil
	}
	if e.dev == nil || e.cfg.ListenPort != cfg.ListenPort || e.cfg.PrivateKey != cfg.PrivateKey || e.cfg.HubIP != cfg.HubIP {
		return e.startLocked(cfg)
	}

	uapi, err := buildUAPIConfig(cfg, false)
	if err != nil {
		return err
	}
	if err := e.dev.IpcSet(uapi); err != nil {
		return fmt.Errorf("sync wireguard hub peers: %w", err)
	}
	if e.acl != nil {
		e.acl.Update(cfg.EnforceACL, cfg.ACLRules)
	}
	e.cfg = cfg
	return nil
}

// Stop shuts down the userspace WireGuard Hub, flushes buffered flows, and releases its UDP port.
func (e *Engine) Stop() {
	e.mu.Lock()
	stopCh := e.flushStop
	doneCh := e.flushDone
	e.flushStop = nil
	e.flushDone = nil
	e.stopLocked()
	st := e.flowStore
	ft := e.flows
	e.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
		<-doneCh
	}
	if st != nil && ft != nil {
		if batch := ft.DrainPending(); len(batch) > 0 {
			_ = st.UpsertHubFlows(batch)
		}
	}
}

// ResetFlows clears buffered in-memory flow records (called when returning to zero_knowledge mode).
func (e *Engine) ResetFlows() {
	e.mu.Lock()
	ft := e.flows
	e.mu.Unlock()
	if ft != nil {
		ft.Reset()
	}
}

func (e *Engine) stopLocked() {
	if e.dev != nil {
		e.dev.Close()
		e.dev = nil
	}
	if e.tunDev != nil {
		_ = e.tunDev.Close()
		e.tunDev = nil
	}
	e.acl = nil
}

// Status returns live running state, packet counters, and per-peer telemetry.
func (e *Engine) Status() HubStatus {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.dev == nil {
		return HubStatus{
			Running:    false,
			ListenPort: e.cfg.ListenPort,
			PublicKey:  e.cfg.PublicKey,
			HubIP:      e.cfg.HubIP,
			VPNCidr:    e.cfg.VPNCidr,
			Peers:      []PeerStats{},
		}
	}

	st := HubStatus{
		Running:    true,
		ListenPort: e.cfg.ListenPort,
		PublicKey:  e.cfg.PublicKey,
		HubIP:      e.cfg.HubIP,
		VPNCidr:    e.cfg.VPNCidr,
		Peers:      []PeerStats{},
	}
	if e.tunDev != nil {
		st.ForwardedPackets = e.tunDev.forwardedPackets.Load()
		st.ACLDroppedPackets = e.tunDev.aclDroppedPackets.Load()
		st.ICMPReplies = e.tunDev.icmpReplies.Load()
	}

	ipcRaw, err := e.dev.IpcGet()
	if err == nil {
		st.Peers = parseIpcPeers(ipcRaw, time.Now())
		st.PeerCount = len(st.Peers)
	}
	return st
}

func buildUAPIConfig(cfg HubRuntimeConfig, includeDeviceKeys bool) (string, error) {
	var b strings.Builder
	if includeDeviceKeys {
		privHex, err := b64KeyToHex(cfg.PrivateKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "private_key=%s\n", privHex)
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	b.WriteString("replace_peers=true\n")

	seenPub := make(map[string]bool, len(cfg.Peers))
	for _, p := range cfg.Peers {
		pubHex, err := b64KeyToHex(p.PublicKey)
		if err != nil || seenPub[pubHex] {
			continue
		}
		seenPub[pubHex] = true
		fmt.Fprintf(&b, "public_key=%s\n", pubHex)
		if strings.TrimSpace(p.PresharedKey) != "" {
			if pskHex, err := b64KeyToHex(p.PresharedKey); err == nil {
				fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
			}
		}
		b.WriteString("replace_allowed_ips=true\n")
		for _, rawCidr := range p.AllowedIPs {
			c := strings.TrimSpace(rawCidr)
			if pref, err := netip.ParsePrefix(c); err == nil {
				fmt.Fprintf(&b, "allowed_ip=%s\n", pref.Masked().String())
			} else if ip, err := netip.ParseAddr(c); err == nil && ip.Is4() {
				fmt.Fprintf(&b, "allowed_ip=%s/32\n", ip.String())
			}
		}
		if p.KeepaliveSec > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.KeepaliveSec)
		}
	}
	return b.String(), nil
}

func parseIpcPeers(ipcRaw string, now time.Time) []PeerStats {
	out := make([]PeerStats, 0)
	var cur *PeerStats

	scanner := bufio.NewScanner(strings.NewReader(ipcRaw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			pubB64, err := hexKeyToB64(v)
			if err != nil {
				cur = nil
				continue
			}
			out = append(out, PeerStats{PublicKey: pubB64})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		switch k {
		case "endpoint":
			// Only expose boolean presence; never store or return peer public IP addresses
			cur.HasEndpoint = strings.TrimSpace(v) != ""
		case "rx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				cur.RxBytes = n
			}
		case "tx_bytes":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				cur.TxBytes = n
			}
		case "last_handshake_time_sec":
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				ts := time.Unix(sec, 0).UTC()
				cur.LastHandshakeAt = ts.Format(time.RFC3339)
				cur.Connected = now.Sub(ts) <= hubPeerConnectedWindow
			}
		}
	}
	return out
}

// ErrNotHubMode is returned when hub operations are attempted in zero_knowledge mode.
var ErrNotHubMode = errors.New("VPS is running in zero_knowledge mode")
