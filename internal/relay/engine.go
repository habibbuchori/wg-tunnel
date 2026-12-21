package relay

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	endpointIdleStaleAfter   = 45 * time.Second
	endpointConnectedWindow  = 180 * time.Second
	pendingRoamTTL           = 10 * time.Second
	udpSocketBufferSize      = 4 * 1024 * 1024 // 4 MiB
	maxUDPPacketSize         = 65535
)

// TunnelConfig defines an opaque port-pair blind UDP relay tunnel.
type TunnelConfig struct {
	ID      string
	PortA   int
	PortB   int
	Enabled bool
	MaxBps  int64 // 0 = unlimited
}

// RelayStats exposes live anonymous telemetry stored strictly in RAM.
// Peer IP addresses are intentionally omitted for zero-knowledge privacy.
type RelayStats struct {
	SideAConnected bool   `json:"sideAConnected"`
	SideALastSeen  string `json:"sideALastSeen,omitempty"`
	SideARxBytes   uint64 `json:"sideARxBytes"`
	SideATxBytes   uint64 `json:"sideATxBytes"`
	SideAPackets   uint64 `json:"sideAPackets"`

	SideBConnected bool   `json:"sideBConnected"`
	SideBLastSeen  string `json:"sideBLastSeen,omitempty"`
	SideBRxBytes   uint64 `json:"sideBRxBytes"`
	SideBTxBytes   uint64 `json:"sideBTxBytes"`
	SideBPackets   uint64 `json:"sideBPackets"`
}

type sideState struct {
	mu               sync.RWMutex
	activeAddr       *net.UDPAddr
	lastSeen         time.Time
	lastRxIndex      uint32
	hasRxIndex       bool
	pendingAddr      *net.UDPAddr
	pendingSenderIdx uint32
	pendingExpiry    time.Time

	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	packets atomic.Uint64
}

type tokenBucket struct {
	mu       sync.Mutex
	maxBps   int64
	tokens   float64
	lastTick time.Time
}

func newTokenBucket(maxBps int64) *tokenBucket {
	return &tokenBucket{
		maxBps:   maxBps,
		tokens:   float64(maxBps),
		lastTick: time.Now(),
	}
}

func (tb *tokenBucket) setRate(maxBps int64) {
	tb.mu.Lock()
	tb.maxBps = maxBps
	tb.tokens = float64(maxBps)
	tb.lastTick = time.Now()
	tb.mu.Unlock()
}

func (tb *tokenBucket) allow(n int) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.maxBps <= 0 {
		return true
	}
	now := time.Now()
	elapsed := now.Sub(tb.lastTick).Seconds()
	tb.lastTick = now
	tb.tokens += elapsed * float64(tb.maxBps)
	burst := float64(tb.maxBps)
	if burst < 65536 {
		burst = 65536
	}
	if tb.tokens > burst {
		tb.tokens = burst
	}
	if tb.tokens < float64(n) {
		return false
	}
	tb.tokens -= float64(n)
	return true
}

type tunnelWorker struct {
	cfg     TunnelConfig
	connA   *net.UDPConn
	connB   *net.UDPConn
	sideA   sideState
	sideB   sideState
	limiter *tokenBucket
	closed  atomic.Bool
	wg      sync.WaitGroup
}

// Engine manages all active Blind UDP Relay workers on the VPS.
type Engine struct {
	bindIP  string
	mu      sync.RWMutex
	workers map[string]*tunnelWorker
}

// NewEngine creates a new Blind UDP Relay engine bound to bindIP (e.g. "0.0.0.0").
func NewEngine(bindIP string) *Engine {
	if bindIP == "" {
		bindIP = "0.0.0.0"
	}
	return &Engine{
		bindIP:  bindIP,
		workers: make(map[string]*tunnelWorker),
	}
}

// StartTunnel binds both UDP sockets for cfg and begins blind WireGuard forwarding.
func (e *Engine) StartTunnel(cfg TunnelConfig) error {
	if !cfg.Enabled {
		return nil
	}

	e.mu.Lock()
	if existing, ok := e.workers[cfg.ID]; ok {
		existing.limiter.setRate(cfg.MaxBps)
		e.mu.Unlock()
		return nil
	}

	connA, err := listenUDP(e.bindIP, cfg.PortA)
	if err != nil {
		e.mu.Unlock()
		return fmt.Errorf("bind portA %d: %w", cfg.PortA, err)
	}
	connB, err := listenUDP(e.bindIP, cfg.PortB)
	if err != nil {
		_ = connA.Close()
		e.mu.Unlock()
		return fmt.Errorf("bind portB %d: %w", cfg.PortB, err)
	}

	w := &tunnelWorker{
		cfg:     cfg,
		connA:   connA,
		connB:   connB,
		limiter: newTokenBucket(cfg.MaxBps),
	}
	e.workers[cfg.ID] = w
	e.mu.Unlock()

	w.wg.Add(2)
	go w.pump(w.connA, w.connB, &w.sideA, &w.sideB)
	go w.pump(w.connB, w.connA, &w.sideB, &w.sideA)
	return nil
}

// StopTunnel immediately closes UDP sockets for id and waits for goroutines to exit.
func (e *Engine) StopTunnel(id string) {
	e.mu.Lock()
	w, ok := e.workers[id]
	if ok {
		delete(e.workers, id)
	}
	e.mu.Unlock()

	if ok {
		w.stop()
	}
}

// UpdateTunnel applies enabled/disabled and rate limit changes live.
func (e *Engine) UpdateTunnel(cfg TunnelConfig) error {
	if !cfg.Enabled {
		e.StopTunnel(cfg.ID)
		return nil
	}
	e.mu.RLock()
	w, running := e.workers[cfg.ID]
	e.mu.RUnlock()
	if running {
		if w.cfg.PortA == cfg.PortA && w.cfg.PortB == cfg.PortB {
			w.limiter.setRate(cfg.MaxBps)
			return nil
		}
		e.StopTunnel(cfg.ID)
	}
	return e.StartTunnel(cfg)
}

// GetStats returns live RAM metrics for a single relay ID.
func (e *Engine) GetStats(id string) RelayStats {
	e.mu.RLock()
	w, ok := e.workers[id]
	e.mu.RUnlock()
	if !ok {
		return RelayStats{}
	}
	return w.stats()
}

// AllStats returns live RAM metrics for all currently running relays.
func (e *Engine) AllStats() map[string]RelayStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make(map[string]RelayStats, len(e.workers))
	for id, w := range e.workers {
		out[id] = w.stats()
	}
	return out
}

// Shutdown cleanly terminates all active UDP relay workers.
func (e *Engine) Shutdown() {
	e.mu.Lock()
	workers := make([]*tunnelWorker, 0, len(e.workers))
	for id, w := range e.workers {
		workers = append(workers, w)
		delete(e.workers, id)
	}
	e.mu.Unlock()

	for _, w := range workers {
		w.stop()
	}
}

func (w *tunnelWorker) stop() {
	w.closed.Store(true)
	_ = w.connA.Close()
	_ = w.connB.Close()
	w.wg.Wait()
}

func (w *tunnelWorker) stats() RelayStats {
	now := time.Now()
	var s RelayStats

	w.sideA.mu.RLock()
	lastA := w.sideA.lastSeen
	w.sideA.mu.RUnlock()
	if !lastA.IsZero() {
		s.SideALastSeen = lastA.UTC().Format(time.RFC3339)
		s.SideAConnected = now.Sub(lastA) <= endpointConnectedWindow
	}
	s.SideARxBytes = w.sideA.rxBytes.Load()
	s.SideATxBytes = w.sideA.txBytes.Load()
	s.SideAPackets = w.sideA.packets.Load()

	w.sideB.mu.RLock()
	lastB := w.sideB.lastSeen
	w.sideB.mu.RUnlock()
	if !lastB.IsZero() {
		s.SideBLastSeen = lastB.UTC().Format(time.RFC3339)
		s.SideBConnected = now.Sub(lastB) <= endpointConnectedWindow
	}
	s.SideBRxBytes = w.sideB.rxBytes.Load()
	s.SideBTxBytes = w.sideB.txBytes.Load()
	s.SideBPackets = w.sideB.packets.Load()

	return s
}

func (w *tunnelWorker) pump(inConn, outConn *net.UDPConn, srcSide, dstSide *sideState) {
	defer w.wg.Done()
	buf := make([]byte, maxUDPPacketSize)

	for {
		n, srcAddr, err := inConn.ReadFromUDP(buf)
		if err != nil {
			if w.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}

		payload := buf[:n]
		pktType, idx, ok := InspectWireGuardPacket(payload)
		if !ok {
			// Silently drop non-WireGuard scanner/junk packets.
			continue
		}

		if !w.limiter.allow(n) {
			continue
		}

		now := time.Now()
		accepted := srcSide.acceptSource(srcAddr, pktType, idx, now)
		if !accepted {
			continue
		}

		srcSide.rxBytes.Add(uint64(n))
		srcSide.packets.Add(1)

		dstAddr := dstSide.resolveDestination(pktType, idx, now)
		if dstAddr == nil {
			continue
		}

		if written, wErr := outConn.WriteToUDP(payload, dstAddr); wErr == nil {
			dstSide.txBytes.Add(uint64(written))
		}
	}
}

// acceptSource implements spoof-resistant, zero-knowledge endpoint tracking:
//   - If no active endpoint or previous endpoint is stale (>45s) or matches activeAddr -> accept & refresh.
//   - If a different source sends Type 4 matching the active session's receiver_index -> accept mid-session roam.
//   - If a different source sends Type 1 (Handshake Initiation) -> stage as pendingAddr without overwriting activeAddr,
//     and allow forwarding so the remote WireGuard peer cryptographically verifies Noise_IKpsk2!
//   - Otherwise -> drop silently.
func (s *sideState) acceptSource(src *net.UDPAddr, pktType WGPacketType, idx uint32, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.activeAddr == nil || now.Sub(s.lastSeen) > endpointIdleStaleAfter || udpAddrEqual(s.activeAddr, src) {
		s.activeAddr = cloneUDPAddr(src)
		s.lastSeen = now
		if pktType == WGTransportData {
			s.lastRxIndex = idx
			s.hasRxIndex = true
		}
		return true
	}

	// Active endpoint is fresh and packet came from a different IP:port.
	switch pktType {
	case WGTransportData:
		if s.hasRxIndex && idx == s.lastRxIndex {
			s.activeAddr = cloneUDPAddr(src)
			s.lastSeen = now
			return true
		}
		return false

	case WGHandshakeInit:
		// Stage pending candidate without disrupting active endpoint.
		// Remote peer's cryptographic Handshake Response (Type 2) will promote it.
		s.pendingAddr = cloneUDPAddr(src)
		s.pendingSenderIdx = idx
		s.pendingExpiry = now.Add(pendingRoamTTL)
		return true

	default:
		return false
	}
}

// resolveDestination returns the target endpoint for outgoing packets, promoting a
// staged pending roam endpoint when a cryptographically verified Type 2 Handshake
// Response matches the pending sender_index.
func (s *sideState) resolveDestination(pktType WGPacketType, idx uint32, now time.Time) *net.UDPAddr {
	if pktType == WGHandshakeResp {
		s.mu.Lock()
		if s.pendingAddr != nil && now.Before(s.pendingExpiry) && idx == s.pendingSenderIdx {
			s.activeAddr = s.pendingAddr
			s.lastSeen = now
			s.hasRxIndex = false
			s.pendingAddr = nil
			s.pendingSenderIdx = 0
			target := cloneUDPAddr(s.activeAddr)
			s.mu.Unlock()
			return target
		}
		s.mu.Unlock()
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.activeAddr == nil {
		return nil
	}
	return cloneUDPAddr(s.activeAddr)
}

func listenUDP(bindIP string, port int) (*net.UDPConn, error) {
	ip := net.ParseIP(bindIP)
	if ip == nil {
		return nil, fmt.Errorf("invalid bind IP %q", bindIP)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(udpSocketBufferSize)
	_ = conn.SetWriteBuffer(udpSocketBufferSize)
	return conn, nil
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	ipCopy := make(net.IP, len(a.IP))
	copy(ipCopy, a.IP)
	return &net.UDPAddr{IP: ipCopy, Port: a.Port, Zone: a.Zone}
}
