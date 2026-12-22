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
	firstDataMatchWindow    = 5 * time.Second
	seqMissingExpireAfter   = 3 * time.Second
	seqRekeyGraceWindow     = 5 * time.Second
	seqMaxPendingMissing    = 64
	seqMaxGapBeforeResync   = 2000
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

	SideAConnected        bool    `json:"sideAConnected"`
	SideALastSeen         string  `json:"sideALastSeen,omitempty"`
	SideARxBytes          uint64  `json:"sideARxBytes"`
	SideATxBytes          uint64  `json:"sideATxBytes"`
	SideAPackets          uint64  `json:"sideAPackets"`
	SideAInitPackets      uint64  `json:"sideAInitPackets"`
	SideARespPackets      uint64  `json:"sideARespPackets"`
	SideADataPackets      uint64  `json:"sideADataPackets"`
	SideADroppedPackets   uint64  `json:"sideADroppedPackets"`
	SideARttMs            float64 `json:"sideARttMs"`
	SideAJitterMs         float64 `json:"sideAJitterMs"`
	SideALossPct          float64 `json:"sideALossPct"`
	SideALostPackets      uint64  `json:"sideALostPackets"`
	SideAReorderedPackets uint64  `json:"sideAReorderedPackets"`
	SideARoamCount        uint64  `json:"sideARoamCount"`

	SideBConnected        bool    `json:"sideBConnected"`
	SideBLastSeen         string  `json:"sideBLastSeen,omitempty"`
	SideBRxBytes          uint64  `json:"sideBRxBytes"`
	SideBTxBytes          uint64  `json:"sideBTxBytes"`
	SideBPackets          uint64  `json:"sideBPackets"`
	SideBInitPackets      uint64  `json:"sideBInitPackets"`
	SideBRespPackets      uint64  `json:"sideBRespPackets"`
	SideBDataPackets      uint64  `json:"sideBDataPackets"`
	SideBDroppedPackets   uint64  `json:"sideBDroppedPackets"`
	SideBRttMs            float64 `json:"sideBRttMs"`
	SideBJitterMs         float64 `json:"sideBJitterMs"`
	SideBLossPct          float64 `json:"sideBLossPct"`
	SideBLostPackets      uint64  `json:"sideBLostPackets"`
	SideBReorderedPackets uint64  `json:"sideBReorderedPackets"`
	SideBRoamCount        uint64  `json:"sideBRoamCount"`
}

// EmptyRelayStats returns a zero-initialized RelayStats with sentinel -1 values
// for unmeasured latency, jitter, and packet loss fields.
func EmptyRelayStats(diagnosis string) RelayStats {
	return RelayStats{
		Listening:      false,
		HandshakeRttMs: -1,
		Diagnosis:      diagnosis,
		SideARttMs:     -1,
		SideAJitterMs:  -1,
		SideALossPct:   -1,
		SideBRttMs:     -1,
		SideBJitterMs:  -1,
		SideBLossPct:   -1,
	}
}

// SideSample carries per-side live state and drained per-tick deltas for HealthMonitor.
type SideSample struct {
	RelayID         string
	Side            string // "A" or "B"
	LastSeen        time.Time
	CurrentRttMs    float64
	CurrentJitterMs float64

	DeltaRttSum      float64
	DeltaRttCount    int
	DeltaRttMin      float64
	DeltaRttMax      float64
	DeltaJitterSum   float64
	DeltaJitterCount int

	DeltaRxDataPkts uint64
	DeltaLostPkts   uint64
	DeltaRoams      uint64
	DeltaRxBytes    uint64
	DeltaTxBytes    uint64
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

	lastInitIdx   uint32
	lastInitAt    time.Time
	expectDataIdx uint32
	expectDataAt  time.Time
	hasExpectData bool

	// Per-side VPS <-> Node latency & jitter (protected by mu)
	lastRttMs     float64
	ewmaRttMs     float64
	jitterMs      float64
	recentLossPct float64

	// Pending per-tick deltas drained by HealthMonitor (protected by mu)
	deltaRttSum        float64
	deltaRttCount      int
	deltaRttMin        float64
	deltaRttMax        float64
	deltaJitterSum     float64
	deltaJitterCount   int
	lastSampleDataPkts uint64
	lastSampleLostPkts uint64
	lastSampleRoams    uint64
	lastSampleRxBytes  uint64
	lastSampleTxBytes  uint64

	// Uplink WireGuard Type 4 counter tracker (protected by mu)
	seqInit      bool
	seqIdx       uint32
	seqHighest   uint64
	prevSeqIdx   uint32
	prevSeqUntil time.Time
	seqMissing   map[uint64]time.Time
	seqReceived  uint64
	seqLost      uint64
	seqReordered uint64

	rxBytes        atomic.Uint64
	txBytes        atomic.Uint64
	packets        atomic.Uint64
	initPackets    atomic.Uint64
	respPackets    atomic.Uint64
	dataPackets    atomic.Uint64
	droppedPackets atomic.Uint64
	roamCount      atomic.Uint64
}

func newSideState() sideState {
	return sideState{
		lastRttMs:     -1,
		ewmaRttMs:     -1,
		jitterMs:      -1,
		recentLossPct: -1,
		deltaRttMin:   -1,
		deltaRttMax:   -1,
	}
}

func roundRttMs(d time.Duration) float64 {
	rttMs := math.Round(float64(d.Microseconds())/100.0) / 10.0
	if rttMs < 0.1 {
		rttMs = 0.1
	}
	return rttMs
}

func roundOneDecimal(v float64) float64 {
	return math.Round(v*10.0) / 10.0
}

func roundTwoDecimals(v float64) float64 {
	return math.Round(v*100.0) / 100.0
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

func (s *sideState) expectFirstData(responderSenderIdx uint32, now time.Time) {
	s.mu.Lock()
	s.expectDataIdx = responderSenderIdx
	s.expectDataAt = now
	s.hasExpectData = true
	s.mu.Unlock()
}

func (s *sideState) matchFirstData(receiverIdx uint32, now time.Time) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hasExpectData && s.expectDataIdx == receiverIdx && now.Sub(s.expectDataAt) <= firstDataMatchWindow {
		t := s.expectDataAt
		s.hasExpectData = false
		return t, true
	}
	return time.Time{}, false
}

func (s *sideState) recordRTT(rttMs float64, _ time.Time) {
	if rttMs < 0.1 {
		rttMs = 0.1
	}
	rttMs = roundOneDecimal(rttMs)

	s.mu.Lock()
	if s.ewmaRttMs < 0 {
		s.ewmaRttMs = rttMs
	} else {
		s.ewmaRttMs = roundOneDecimal(0.7*s.ewmaRttMs + 0.3*rttMs)
	}
	if s.lastRttMs >= 0 {
		diff := math.Abs(rttMs - s.lastRttMs)
		if s.jitterMs < 0 {
			s.jitterMs = roundOneDecimal(diff)
		} else {
			s.jitterMs = roundOneDecimal(s.jitterMs + (diff-s.jitterMs)/4.0)
		}
		s.deltaJitterSum += s.jitterMs
		s.deltaJitterCount++
	}
	s.lastRttMs = rttMs

	s.deltaRttSum += rttMs
	s.deltaRttCount++
	if s.deltaRttMin < 0 || rttMs < s.deltaRttMin {
		s.deltaRttMin = rttMs
	}
	if s.deltaRttMax < 0 || rttMs > s.deltaRttMax {
		s.deltaRttMax = rttMs
	}
	s.mu.Unlock()
}

func (s *sideState) trackSequence(idx uint32, counter uint64, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.seqInit {
		s.seqInit = true
		s.seqIdx = idx
		s.seqHighest = counter
		s.seqReceived++
		if counter > 0 && counter <= 16 {
			if s.seqMissing == nil {
				s.seqMissing = make(map[uint64]time.Time)
			}
			for c := uint64(0); c < counter; c++ {
				s.seqMissing[c] = now
			}
		}
		return
	}

	if idx != s.seqIdx {
		// Trailing packet from previous session during WireGuard rekey
		if idx == s.prevSeqIdx && now.Before(s.prevSeqUntil) {
			s.seqReceived++
			return
		}
		// Flush missing packets from previous session older than 1s into seqLost
		for c, ts := range s.seqMissing {
			if now.Sub(ts) >= time.Second {
				s.seqLost++
			}
			delete(s.seqMissing, c)
		}
		s.prevSeqIdx = s.seqIdx
		s.prevSeqUntil = now.Add(seqRekeyGraceWindow)
		s.seqIdx = idx
		s.seqHighest = counter
		s.seqReceived++
		if counter > 0 && counter <= 16 {
			if s.seqMissing == nil {
				s.seqMissing = make(map[uint64]time.Time)
			}
			for c := uint64(0); c < counter; c++ {
				s.seqMissing[c] = now
			}
		}
		return
	}

	if counter == s.seqHighest+1 {
		// Clean in-order hot path (zero allocations)
		s.seqHighest = counter
		s.seqReceived++
		return
	}

	if counter > s.seqHighest+1 {
		gap := counter - s.seqHighest - 1
		if gap > seqMaxGapBeforeResync {
			// Huge jump -> resync without polluting loss stats
			s.seqHighest = counter
			for c := range s.seqMissing {
				delete(s.seqMissing, c)
			}
			s.seqReceived++
			return
		}
		if s.seqMissing == nil {
			s.seqMissing = make(map[uint64]time.Time)
		}
		start := s.seqHighest + 1
		if gap > seqMaxPendingMissing {
			s.seqLost += gap - seqMaxPendingMissing
			start = counter - seqMaxPendingMissing
		}
		for c := start; c < counter; c++ {
			s.seqMissing[c] = now
		}
		s.seqHighest = counter
		s.seqReceived++
		if len(s.seqMissing) > seqMaxPendingMissing {
			s.sweepMissingLocked(now)
			// Enforce hard cap by expiring oldest counters
			for len(s.seqMissing) > seqMaxPendingMissing {
				var oldestC uint64
				first := true
				for c := range s.seqMissing {
					if first || c < oldestC {
						oldestC = c
						first = false
					}
				}
				delete(s.seqMissing, oldestC)
				s.seqLost++
			}
		}
		return
	}

	if counter < s.seqHighest {
		if _, ok := s.seqMissing[counter]; ok {
			delete(s.seqMissing, counter)
			s.seqReordered++
			s.seqReceived++
		}
		return
	}
	// counter == s.seqHighest -> duplicate packet, ignore
}

func (s *sideState) sweepMissingLocked(now time.Time) {
	for c, ts := range s.seqMissing {
		if now.Sub(ts) >= seqMissingExpireAfter {
			delete(s.seqMissing, c)
			s.seqLost++
		}
	}
}

func (s *sideState) sweepMissing(now time.Time) {
	s.mu.Lock()
	s.sweepMissingLocked(now)
	s.mu.Unlock()
}

func (s *sideState) setRecentLossPct(pct float64) {
	s.mu.Lock()
	s.recentLossPct = pct
	s.mu.Unlock()
}

func (s *sideState) drainSample(relayID, side string, now time.Time) SideSample {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepMissingLocked(now)

	curData := s.seqReceived
	curLost := s.seqLost
	curRoams := s.roamCount.Load()
	curRx := s.rxBytes.Load()
	curTx := s.txBytes.Load()

	var dData, dLost, dRoams, dRx, dTx uint64
	if curData >= s.lastSampleDataPkts {
		dData = curData - s.lastSampleDataPkts
	}
	if curLost >= s.lastSampleLostPkts {
		dLost = curLost - s.lastSampleLostPkts
	}
	if curRoams >= s.lastSampleRoams {
		dRoams = curRoams - s.lastSampleRoams
	}
	if curRx >= s.lastSampleRxBytes {
		dRx = curRx - s.lastSampleRxBytes
	}
	if curTx >= s.lastSampleTxBytes {
		dTx = curTx - s.lastSampleTxBytes
	}

	s.lastSampleDataPkts = curData
	s.lastSampleLostPkts = curLost
	s.lastSampleRoams = curRoams
	s.lastSampleRxBytes = curRx
	s.lastSampleTxBytes = curTx

	sample := SideSample{
		RelayID:          relayID,
		Side:             side,
		LastSeen:         s.lastSeen,
		CurrentRttMs:     s.ewmaRttMs,
		CurrentJitterMs:  s.jitterMs,
		DeltaRttSum:      s.deltaRttSum,
		DeltaRttCount:    s.deltaRttCount,
		DeltaRttMin:      s.deltaRttMin,
		DeltaRttMax:      s.deltaRttMax,
		DeltaJitterSum:   s.deltaJitterSum,
		DeltaJitterCount: s.deltaJitterCount,
		DeltaRxDataPkts:  dData,
		DeltaLostPkts:    dLost,
		DeltaRoams:       dRoams,
		DeltaRxBytes:     dRx,
		DeltaTxBytes:     dTx,
	}

	s.deltaRttSum = 0
	s.deltaRttCount = 0
	s.deltaRttMin = -1
	s.deltaRttMax = -1
	s.deltaJitterSum = 0
	s.deltaJitterCount = 0

	return sample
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
		sideA:          newSideState(),
		sideB:          newSideState(),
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
		return EmptyRelayStats(DiagRelayDisabled)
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

// SnapshotSides sweeps expired missing sequence entries and drains per-tick quality
// deltas for both sides of every currently running relay worker.
func (e *Engine) SnapshotSides(now time.Time) []SideSample {
	e.mu.RLock()
	workers := make([]*tunnelWorker, 0, len(e.workers))
	for _, w := range e.workers {
		workers = append(workers, w)
	}
	e.mu.RUnlock()

	out := make([]SideSample, 0, len(workers)*2)
	for _, w := range workers {
		out = append(out, w.sideA.drainSample(w.cfg.ID, "A", now))
		out = append(out, w.sideB.drainSample(w.cfg.ID, "B", now))
	}
	return out
}

// SweepAll sweeps expired missing sequence entries across all running workers.
func (e *Engine) SweepAll(now time.Time) {
	e.mu.RLock()
	workers := make([]*tunnelWorker, 0, len(e.workers))
	for _, w := range e.workers {
		workers = append(workers, w)
	}
	e.mu.RUnlock()
	for _, w := range workers {
		w.sideA.sweepMissing(now)
		w.sideB.sweepMissing(now)
	}
}

// SetSideRecentLossPct updates the rolling recent loss percentage displayed in RelayStats.
func (e *Engine) SetSideRecentLossPct(relayID, side string, lossPct float64) {
	e.mu.RLock()
	w, ok := e.workers[relayID]
	e.mu.RUnlock()
	if !ok {
		return
	}
	if side == "A" {
		w.sideA.setRecentLossPct(lossPct)
	} else if side == "B" {
		w.sideB.setRecentLossPct(lossPct)
	}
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
	s := EmptyRelayStats("")
	s.Listening = !w.closed.Load()

	w.sideA.mu.RLock()
	lastA := w.sideA.lastSeen
	s.SideARttMs = w.sideA.ewmaRttMs
	s.SideAJitterMs = w.sideA.jitterMs
	s.SideALostPackets = w.sideA.seqLost
	s.SideAReorderedPackets = w.sideA.seqReordered
	if w.sideA.recentLossPct >= 0 {
		s.SideALossPct = w.sideA.recentLossPct
	} else if total := w.sideA.seqReceived + w.sideA.seqLost; total > 0 {
		s.SideALossPct = roundTwoDecimals(float64(w.sideA.seqLost) * 100.0 / float64(total))
	}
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
	s.SideARoamCount = w.sideA.roamCount.Load()

	w.sideB.mu.RLock()
	lastB := w.sideB.lastSeen
	s.SideBRttMs = w.sideB.ewmaRttMs
	s.SideBJitterMs = w.sideB.jitterMs
	s.SideBLostPackets = w.sideB.seqLost
	s.SideBReorderedPackets = w.sideB.seqReordered
	if w.sideB.recentLossPct >= 0 {
		s.SideBLossPct = w.sideB.recentLossPct
	} else if total := w.sideB.seqReceived + w.sideB.seqLost; total > 0 {
		s.SideBLossPct = roundTwoDecimals(float64(w.sideB.seqLost) * 100.0 / float64(total))
	}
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
	s.SideBRoamCount = w.sideB.roamCount.Load()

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
		hdr, ok := ParseWireGuardHeader(payload)
		if !ok {
			// Silently drop non-WireGuard scanner/junk packets.
			srcSide.droppedPackets.Add(1)
			continue
		}

		if !w.limiter.allow(n) {
			srcSide.droppedPackets.Add(1)
			continue
		}

		idx := hdr.ReceiverIndex
		if hdr.Type == WGHandshakeInit {
			idx = hdr.SenderIndex
		}

		now := time.Now()
		accepted := srcSide.acceptSource(srcAddr, hdr.Type, idx, now)
		if !accepted {
			srcSide.droppedPackets.Add(1)
			continue
		}

		srcSide.rxBytes.Add(uint64(n))
		srcSide.packets.Add(1)
		switch hdr.Type {
		case WGHandshakeInit:
			srcSide.initPackets.Add(1)
			srcSide.recordInit(hdr.SenderIndex, now)
		case WGHandshakeResp:
			srcSide.respPackets.Add(1)
			if tInit, matched := dstSide.matchInitTime(hdr.ReceiverIndex, now); matched {
				rttMs := roundRttMs(now.Sub(tInit))
				// Exact VPS <-> Responder (srcSide) RTT!
				srcSide.recordRTT(rttMs, now)
				w.recordHandshake(now, rttMs, true)
			} else {
				w.recordHandshake(now, -1, false)
			}
		case WGTransportData:
			srcSide.dataPackets.Add(1)
			srcSide.trackSequence(hdr.ReceiverIndex, hdr.Counter, now)
			if hdr.Counter == 0 {
				if tResp, matched := srcSide.matchFirstData(hdr.ReceiverIndex, now); matched {
					rttMs := roundRttMs(now.Sub(tResp))
					// Exact VPS <-> Initiator (srcSide) RTT via Type 2 -> Type 4 (counter=0)!
					srcSide.recordRTT(rttMs, now)
				}
			}
		}

		dstAddr := dstSide.resolveDestination(hdr.Type, idx, now)
		if dstAddr == nil {
			continue
		}

		if written, wErr := outConn.WriteToUDP(payload, dstAddr); wErr == nil {
			dstSide.txBytes.Add(uint64(written))
			if hdr.Type == WGHandshakeResp {
				dstSide.expectFirstData(hdr.SenderIndex, time.Now())
			}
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
		if s.activeAddr != nil && !udpAddrEqual(s.activeAddr, src) {
			s.roamCount.Add(1)
		}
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
			if s.activeAddr != nil && !udpAddrEqual(s.activeAddr, src) {
				s.roamCount.Add(1)
			}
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
			if s.activeAddr != nil && !udpAddrEqual(s.activeAddr, s.pendingAddr) {
				s.roamCount.Add(1)
			}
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
