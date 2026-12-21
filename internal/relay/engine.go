package relay

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	endpointIdleStaleAfter  = 45 * time.Second
	endpointConnectedWindow = 180 * time.Second
	pendingRoamTTL          = 10 * time.Second
	initMatchWindow         = 15 * time.Second
	udpSocketBufferSize     = 4 * 1024 * 1024 // 4 MiB
	maxUDPPacketSize        = 65535
)

// Zero-knowledge diagnostic verdict codes derived purely from WireGuard wire framing.
const (
	DiagRelayDisabled        = "RELAY_DISABLED"
	DiagSocketNotBound       = "SOCKET_NOT_BOUND"
	DiagConnectedE2EE        = "CONNECTED_E2EE"
	DiagHandshakeKeyMismatch = "HANDSHAKE_FAILED_KEY_MISMATCH"
	DiagWaitingSideA         = "WAITING_SIDE_A"
	DiagWaitingSideB         = "WAITING_SIDE_B"
	DiagNoTraffic            = "NO_TRAFFIC"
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
	Listening         bool    `json:"listening"`
	HandshakeVerified bool    `json:"handshakeVerified"`
	LastHandshakeAt   string  `json:"lastHandshakeAt,omitempty"`
	HandshakeRttMs    float64 `json:"handshakeRttMs"`
	HandshakeCount    uint64  `json:"handshakeCount"`
	Diagnosis         string  `json:"diagnosis"`

	SideAConnected      bool   `json:"sideAConnected"`
	SideALastSeen       string `json:"sideALastSeen,omitempty"`
	SideARxBytes        uint64 `json:"sideARxBytes"`
	SideATxBytes        uint64 `json:"sideATxBytes"`
	SideAPackets        uint64 `json:"sideAPackets"`
	SideAInitPackets    uint64 `json:"sideAInitPackets"`
	SideARespPackets    uint64 `json:"sideARespPackets"`
	SideADataPackets    uint64 `json:"sideADataPackets"`
	SideADroppedPackets uint64 `json:"sideADroppedPackets"`

	SideBConnected      bool   `json:"sideBConnected"`
	SideBLastSeen       string `json:"sideBLastSeen,omitempty"`
	SideBRxBytes        uint64 `json:"sideBRxBytes"`
	SideBTxBytes        uint64 `json:"sideBTxBytes"`
	SideBPackets        uint64 `json:"sideBPackets"`
	SideBInitPackets    uint64 `json:"sideBInitPackets"`
	SideBRespPackets    uint64 `json:"sideBRespPackets"`
	SideBDataPackets    uint64 `json:"sideBDataPackets"`
	SideBDroppedPackets uint64 `json:"sideBDroppedPackets"`
}

// ProbeResult is returned by Engine.ProbeTunnel after observing live packet activity.
type ProbeResult struct {
	CheckedAt         string     `json:"checkedAt"`
	ProbeDurationMs   int64      `json:"probeDurationMs"`
	DeltaSideAPackets uint64     `json:"deltaSideAPackets"`
	DeltaSideBPackets uint64     `json:"deltaSideBPackets"`
	DeltaHandshakes   uint64     `json:"deltaHandshakes"`
	Stats             RelayStats `json:"stats"`
}

// DiagnoseRelay evaluates an actionable zero-knowledge connectivity verdict.
func DiagnoseRelay(enabled bool, s RelayStats) string {
	if !enabled {
		return DiagRelayDisabled
	}
	if !s.Listening {
		return DiagSocketNotBound
	}
	if s.SideAConnected && s.SideBConnected {
		if s.HandshakeVerified || (s.SideADataPackets > 0 && s.SideBDataPackets > 0) {
			return DiagConnectedE2EE
		}
		if s.SideAInitPackets > 0 || s.SideBInitPackets > 0 {
			return DiagHandshakeKeyMismatch
		}
		return DiagConnectedE2EE
	}
	if s.SideAConnected && !s.SideBConnected {
		return DiagWaitingSideB
	}
	if !s.SideAConnected && s.SideBConnected {
		return DiagWaitingSideA
	}
	return DiagNoTraffic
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

	lastInitIdx uint32
	lastInitAt  time.Time

	rxBytes        atomic.Uint64
	txBytes        atomic.Uint64
	packets        atomic.Uint64
	initPackets    atomic.Uint64
	respPackets    atomic.Uint64
	dataPackets    atomic.Uint64
	droppedPackets atomic.Uint64
}

func (s *sideState) recordInit(senderIdx uint32, now time.Time) {
	s.mu.Lock()
	s.lastInitIdx = senderIdx
	s.lastInitAt = now
	s.mu.Unlock()
}

func (s *sideState) matchInitTime(receiverIdx uint32, now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastInitAt.IsZero() && s.lastInitIdx == receiverIdx && now.Sub(s.lastInitAt) <= initMatchWindow {
		t := s.lastInitAt
		s.lastInitAt = time.Time{}
		return t, true
	}
	return time.Time{}, false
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

	hsMu            sync.RWMutex
	lastHandshakeAt time.Time
	handshakeRttMs  float64
	handshakeCount  atomic.Uint64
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
		cfg:            cfg,
		connA:          connA,
		connB:          connB,
		limiter:        newTokenBucket(cfg.MaxBps),
		handshakeRttMs: -1,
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
		return RelayStats{
			Listening:      false,
			HandshakeRttMs: -1,
			Diagnosis:      DiagRelayDisabled,
		}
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

// ProbeTunnel observes live WireGuard packet & handshake activity on relay id for up to window,
// exiting early once bidirectional packet activity or a fresh handshake is detected.
func (e *Engine) ProbeTunnel(ctx context.Context, id string, enabled bool, window time.Duration) ProbeResult {
	start := time.Now()
	before := e.GetStats(id)

	if enabled && before.Listening && window > 0 {
		deadline := time.NewTimer(window)
		ticker := time.NewTicker(150 * time.Millisecond)
		defer deadline.Stop()
		defer ticker.Stop()

	loop:
		for {
			select {
			case <-ctx.Done():
				break loop
			case <-deadline.C:
				break loop
			case <-ticker.C:
				cur := e.GetStats(id)
				if cur.HandshakeCount > before.HandshakeCount ||
					(cur.SideAPackets > before.SideAPackets && cur.SideBPackets > before.SideBPackets) {
					break loop
				}
			}
		}
	}

	after := e.GetStats(id)
	after.Diagnosis = DiagnoseRelay(enabled, after)

	var dA, dB, dH uint64
	if after.SideAPackets >= before.SideAPackets {
		dA = after.SideAPackets - before.SideAPackets
	}
	if after.SideBPackets >= before.SideBPackets {
		dB = after.SideBPackets - before.SideBPackets
	}
	if after.HandshakeCount >= before.HandshakeCount {
		dH = after.HandshakeCount - before.HandshakeCount
	}

	return ProbeResult{
		CheckedAt:         time.Now().UTC().Format(time.RFC3339),
		ProbeDurationMs:   time.Since(start).Milliseconds(),
		DeltaSideAPackets: dA,
		DeltaSideBPackets: dB,
		DeltaHandshakes:   dH,
		Stats:             after,
	}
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

func (w *tunnelWorker) recordHandshake(now time.Time, rttMs float64, hasRtt bool) {
	w.hsMu.Lock()
	w.lastHandshakeAt = now
	if hasRtt {
		w.handshakeRttMs = rttMs
	}
	w.hsMu.Unlock()
	w.handshakeCount.Add(1)
}

func (w *tunnelWorker) stats() RelayStats {
	now := time.Now()
	s := RelayStats{
		Listening:      !w.closed.Load(),
		HandshakeRttMs: -1,
	}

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
	s.SideAInitPackets = w.sideA.initPackets.Load()
	s.SideARespPackets = w.sideA.respPackets.Load()
	s.SideADataPackets = w.sideA.dataPackets.Load()
	s.SideADroppedPackets = w.sideA.droppedPackets.Load()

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
	s.SideBInitPackets = w.sideB.initPackets.Load()
	s.SideBRespPackets = w.sideB.respPackets.Load()
	s.SideBDataPackets = w.sideB.dataPackets.Load()
	s.SideBDroppedPackets = w.sideB.droppedPackets.Load()

	w.hsMu.RLock()
	lastHS := w.lastHandshakeAt
	rtt := w.handshakeRttMs
	w.hsMu.RUnlock()
	s.HandshakeCount = w.handshakeCount.Load()
	s.HandshakeRttMs = rtt
	if !lastHS.IsZero() {
		s.LastHandshakeAt = lastHS.UTC().Format(time.RFC3339)
	}
	s.HandshakeVerified = (!lastHS.IsZero() && now.Sub(lastHS) <= endpointConnectedWindow) ||
		(s.SideAConnected && s.SideBConnected && s.SideADataPackets > 0 && s.SideBDataPackets > 0)

	s.Diagnosis = DiagnoseRelay(w.cfg.Enabled, s)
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
			srcSide.droppedPackets.Add(1)
			continue
		}

		if !w.limiter.allow(n) {
			srcSide.droppedPackets.Add(1)
			continue
		}

		now := time.Now()
		accepted := srcSide.acceptSource(srcAddr, pktType, idx, now)
		if !accepted {
			srcSide.droppedPackets.Add(1)
			continue
		}

		srcSide.rxBytes.Add(uint64(n))
		srcSide.packets.Add(1)
		switch pktType {
		case WGHandshakeInit:
			srcSide.initPackets.Add(1)
			srcSide.recordInit(idx, now)
		case WGHandshakeResp:
			srcSide.respPackets.Add(1)
			if tInit, matched := dstSide.matchInitTime(idx, now); matched {
				rttMs := math.Round(float64(now.Sub(tInit).Microseconds())/100.0) / 10.0
				if rttMs < 0.1 {
					rttMs = 0.1
				}
				w.recordHandshake(now, rttMs, true)
			} else {
				w.recordHandshake(now, -1, false)
			}
		case WGTransportData:
			srcSide.dataPackets.Add(1)
		}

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
