package relay

import (
	"log"
	"sort"
	"sync"
	"time"

	"wg-panel/internal/store"
)

const (
	DefaultSampleInterval   = 15 * time.Second
	DefaultFlushInterval    = 60 * time.Second
	DefaultPruneInterval    = time.Hour
	SideOnlineThreshold     = 90 * time.Second
	RawBucketGranularity    = int64(60)
	RollupBucketGranularity = int64(900)
	RawBucketMaxAge         = 24 * time.Hour
	BucketRetention         = 7 * 24 * time.Hour
	OutageRetention         = 30 * 24 * time.Hour
)

// HealthBucketPoint is a single aggregated time-series slot for a relay side.
type HealthBucketPoint struct {
	BucketTS      int64   `json:"bucketTs"`
	SamplesTotal  int     `json:"samplesTotal"`
	SamplesOnline int     `json:"samplesOnline"`
	AvgRttMs      float64 `json:"avgRttMs"`
	MinRttMs      float64 `json:"minRttMs"`
	MaxRttMs      float64 `json:"maxRttMs"`
	AvgJitterMs   float64 `json:"avgJitterMs"`
	LossPct       float64 `json:"lossPct"`
	RxDataPkts    int64   `json:"rxDataPkts"`
	LostPkts      int64   `json:"lostPkts"`
	RoamCount     int64   `json:"roamCount"`
	RxBytes       int64   `json:"rxBytes"`
	TxBytes       int64   `json:"txBytes"`
}

// RelaySideHealth summarizes quality, uptime, and outage metrics for one anonymous (relayId, side).
type RelaySideHealth struct {
	RelayID          string              `json:"relayId"`
	Side             string              `json:"side"`
	Enabled          bool                `json:"enabled"`
	Online           bool                `json:"online"`
	EverSeen         bool                `json:"everSeen"`
	LastSeen         string              `json:"lastSeen,omitempty"`
	CurrentRttMs     float64             `json:"currentRttMs"`
	CurrentJitterMs  float64             `json:"currentJitterMs"`
	CurrentLossPct   float64             `json:"currentLossPct"`
	UptimePct        float64             `json:"uptimePct"` // -1 if unobserved
	SamplesTotal     int                 `json:"samplesTotal"`
	SamplesOnline    int                 `json:"samplesOnline"`
	AvgRttMs         float64             `json:"avgRttMs"`
	MinRttMs         float64             `json:"minRttMs"`
	MaxRttMs         float64             `json:"maxRttMs"`
	AvgJitterMs      float64             `json:"avgJitterMs"`
	LossPct          float64             `json:"lossPct"`
	RxDataPkts       int64               `json:"rxDataPkts"`
	LostPkts         int64               `json:"lostPkts"`
	RoamCount        int64               `json:"roamCount"`
	RxBytes          int64               `json:"rxBytes"`
	TxBytes          int64               `json:"txBytes"`
	OutageCount      int                 `json:"outageCount"`
	TotalDowntimeSec int64               `json:"totalDowntimeSec"`
	LongestOutageSec int64               `json:"longestOutageSec"`
	LastDownAt       int64               `json:"lastDownAt"`
	OngoingOutageSec int64               `json:"ongoingOutageSec"`
	Buckets          []HealthBucketPoint `json:"buckets"`
}

// HealthReport is the Zero-Knowledge response payload for GET /api/monitoring/health.
type HealthReport struct {
	Range              string              `json:"range"`
	SinceTS            int64               `json:"sinceTs"`
	NowTS              int64               `json:"nowTs"`
	BucketSec          int64               `json:"bucketSec"`
	OnlineThresholdSec int64               `json:"onlineThresholdSec"`
	Sides              []RelaySideHealth   `json:"sides"`
	Outages            []store.OutageEvent `json:"outages"`
}

type lossRingSlot struct {
	data uint64
	lost uint64
}

type monitoredSide struct {
	everSeen        bool
	state           string // "unknown" | "online" | "offline" | "paused"
	openOutageSince int64
	lossRing        [4]lossRingSlot
	lossIdx         int
}

type bucketKey struct {
	relayID  string
	side     string
	bucketTS int64
}

// HealthMonitor samples Blind UDP Relay sides continuously in the background,
// tracks online/offline outage transitions, and persists compact zero-knowledge
// rollups into SQLite.
type HealthMonitor struct {
	engine *Engine
	store  *store.Store

	sampleInterval time.Duration
	flushInterval  time.Duration
	pruneInterval  time.Duration

	mu             sync.Mutex
	seeded         bool
	sideTrack      map[string]*monitoredSide
	pendingBuckets map[bucketKey]*store.HealthBucket

	stopCh  chan struct{}
	doneCh  chan struct{}
	started bool
}

// NewHealthMonitor creates a HealthMonitor with default production intervals.
func NewHealthMonitor(eng *Engine, st *store.Store) *HealthMonitor {
	return &HealthMonitor{
		engine:         eng,
		store:          st,
		sampleInterval: DefaultSampleInterval,
		flushInterval:  DefaultFlushInterval,
		pruneInterval:  DefaultPruneInterval,
		sideTrack:      make(map[string]*monitoredSide),
		pendingBuckets: make(map[bucketKey]*store.HealthBucket),
	}
}

func (m *HealthMonitor) seedFromStoreLocked() {
	if m.seeded || m.store == nil {
		return
	}
	m.seeded = true

	if seen, err := m.store.ListSeenRelaySides(); err == nil {
		for k := range seen {
			ms := m.getOrCreateSideLocked(k)
			ms.everSeen = true
		}
	}
	if open, err := m.store.ListOpenOutages(); err == nil {
		for k, startedAt := range open {
			ms := m.getOrCreateSideLocked(k)
			ms.everSeen = true
			ms.openOutageSince = startedAt
			ms.state = "offline"
		}
	}
}

func (m *HealthMonitor) getOrCreateSideLocked(key string) *monitoredSide {
	ms, ok := m.sideTrack[key]
	if !ok {
		ms = &monitoredSide{state: "unknown"}
		m.sideTrack[key] = ms
	}
	return ms
}

// Start launches the background health sampler, periodic SQLite flusher, and hourly pruner.
func (m *HealthMonitor) Start() {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.seedFromStoreLocked()
	m.stopCh = make(chan struct{})
	m.doneCh = make(chan struct{})
	m.started = true
	m.mu.Unlock()

	go m.loop()
}

// Stop stops the background monitor and flushes any unflushed in-RAM buckets to SQLite.
func (m *HealthMonitor) Stop() {
	m.mu.Lock()
	if !m.started {
		m.mu.Unlock()
		_ = m.Flush()
		return
	}
	stopCh := m.stopCh
	doneCh := m.doneCh
	m.started = false
	m.mu.Unlock()

	close(stopCh)
	<-doneCh
	_ = m.Flush()
}

func (m *HealthMonitor) loop() {
	defer close(m.doneCh)
	sampleTicker := time.NewTicker(m.sampleInterval)
	flushTicker := time.NewTicker(m.flushInterval)
	pruneTicker := time.NewTicker(m.pruneInterval)
	defer sampleTicker.Stop()
	defer flushTicker.Stop()
	defer pruneTicker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case now := <-sampleTicker.C:
			m.SampleNow(now)
		case <-flushTicker.C:
			if err := m.Flush(); err != nil {
				log.Printf("WARNING: health monitor flush failed: %v", err)
			}
		case now := <-pruneTicker.C:
			if err := m.Prune(now); err != nil {
				log.Printf("WARNING: health monitor prune failed: %v", err)
			}
		}
	}
}

// SampleNow captures one synchronous monitoring tick across all running relays.
// Exported for deterministic unit testing.
func (m *HealthMonitor) SampleNow(now time.Time) {
	if m.engine == nil {
		return
	}
	samples := m.engine.SnapshotSides(now)
	nowUnix := now.Unix()
	slotTS := (nowUnix / RawBucketGranularity) * RawBucketGranularity

	type outageAction struct {
		relayID   string
		side      string
		resolve   bool
		timestamp int64
	}
	var actions []outageAction
	type lossUpdate struct {
		relayID string
		side    string
		pct     float64
	}
	var lossUpdates []lossUpdate

	m.mu.Lock()
	m.seedFromStoreLocked()

	for _, smp := range samples {
		key := smp.RelayID + ":" + smp.Side
		ms := m.getOrCreateSideLocked(key)

		// Update 60s (4-tick) rolling loss window
		ms.lossRing[ms.lossIdx] = lossRingSlot{data: smp.DeltaRxDataPkts, lost: smp.DeltaLostPkts}
		ms.lossIdx = (ms.lossIdx + 1) % len(ms.lossRing)
		var ringData, ringLost uint64
		for _, slot := range ms.lossRing {
			ringData += slot.data
			ringLost += slot.lost
		}
		if ringData+ringLost > 0 {
			pct := roundTwoDecimals(float64(ringLost) * 100.0 / float64(ringData+ringLost))
			lossUpdates = append(lossUpdates, lossUpdate{relayID: smp.RelayID, side: smp.Side, pct: pct})
		}

		online := !smp.LastSeen.IsZero() && now.Sub(smp.LastSeen) <= SideOnlineThreshold

		if online {
			ms.everSeen = true
			if ms.openOutageSince > 0 {
				actions = append(actions, outageAction{
					relayID:   smp.RelayID,
					side:      smp.Side,
					resolve:   true,
					timestamp: nowUnix,
				})
				ms.openOutageSince = 0
			}
			ms.state = "online"
		} else if ms.everSeen && ms.state != "offline" && ms.state != "paused" {
			startedAt := nowUnix
			if !smp.LastSeen.IsZero() {
				est := smp.LastSeen.Add(SideOnlineThreshold).Unix()
				if est > 0 && est < startedAt {
					startedAt = est
				}
			}
			actions = append(actions, outageAction{
				relayID:   smp.RelayID,
				side:      smp.Side,
				resolve:   false,
				timestamp: startedAt,
			})
			ms.openOutageSince = startedAt
			ms.state = "offline"
		}

		if !ms.everSeen && !online {
			// Skip recording unobserved relays so newly created nodes stay cleanly "Belum Terukur".
			continue
		}

		bk := bucketKey{relayID: smp.RelayID, side: smp.Side, bucketTS: slotTS}
		b, ok := m.pendingBuckets[bk]
		if !ok {
			b = &store.HealthBucket{
				RelayID:     smp.RelayID,
				Side:        smp.Side,
				Granularity: RawBucketGranularity,
				BucketTS:    slotTS,
				RttMinMs:    -1,
				RttMaxMs:    -1,
			}
			m.pendingBuckets[bk] = b
		}
		b.SamplesTotal++
		if online {
			b.SamplesOnline++
		}
		if smp.DeltaRttCount > 0 {
			b.RttSumMs += smp.DeltaRttSum
			b.RttCount += smp.DeltaRttCount
			if smp.DeltaRttMin >= 0 && (b.RttMinMs < 0 || smp.DeltaRttMin < b.RttMinMs) {
				b.RttMinMs = smp.DeltaRttMin
			}
			if smp.DeltaRttMax >= 0 && (b.RttMaxMs < 0 || smp.DeltaRttMax > b.RttMaxMs) {
				b.RttMaxMs = smp.DeltaRttMax
			}
		}
		if smp.DeltaJitterCount > 0 {
			b.JitterSumMs += smp.DeltaJitterSum
			b.JitterCount += smp.DeltaJitterCount
		}
		b.RxDataPkts += int64(smp.DeltaRxDataPkts)
		b.LostPkts += int64(smp.DeltaLostPkts)
		b.RoamCount += int64(smp.DeltaRoams)
		b.RxBytes += int64(smp.DeltaRxBytes)
		b.TxBytes += int64(smp.DeltaTxBytes)
	}
	m.mu.Unlock()

	for _, lu := range lossUpdates {
		m.engine.SetSideRecentLossPct(lu.relayID, lu.side, lu.pct)
	}

	if m.store != nil {
		for _, act := range actions {
			if act.resolve {
				if err := m.store.ResolveOpenOutage(act.relayID, act.side, act.timestamp); err != nil {
					log.Printf("WARNING: failed to resolve outage for %s:%s: %v", act.relayID, act.side, err)
				}
			} else {
				if err := m.store.RecordOutageStart(act.relayID, act.side, act.timestamp); err != nil {
					log.Printf("WARNING: failed to record outage start for %s:%s: %v", act.relayID, act.side, err)
				}
			}
		}
	}
}

// Flush persists all pending in-RAM buckets to SQLite.
func (m *HealthMonitor) Flush() error {
	if m.store == nil {
		return nil
	}
	m.mu.Lock()
	if len(m.pendingBuckets) == 0 {
		m.mu.Unlock()
		return nil
	}
	batch := make([]store.HealthBucket, 0, len(m.pendingBuckets))
	for _, b := range m.pendingBuckets {
		batch = append(batch, *b)
	}
	m.pendingBuckets = make(map[bucketKey]*store.HealthBucket)
	m.mu.Unlock()

	return m.store.UpsertHealthBuckets(batch)
}

// Prune rolls up 1-minute buckets older than 24h into 15-minute buckets and removes expired rows.
func (m *HealthMonitor) Prune(now time.Time) error {
	if m.store == nil {
		return nil
	}
	rollupBefore := now.Add(-RawBucketMaxAge).Unix()
	bucketCutoff := now.Add(-BucketRetention).Unix()
	outageCutoff := now.Add(-OutageRetention).Unix()
	return m.store.RollupAndPruneHealthData(rollupBefore, bucketCutoff, outageCutoff)
}

// OnRelayDisabled pauses tracking on both sides of relayID so intentional disable does not record fake outages.
func (m *HealthMonitor) OnRelayDisabled(relayID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, side := range []string{"A", "B"} {
		if ms, ok := m.sideTrack[relayID+":"+side]; ok {
			ms.state = "paused"
		}
	}
}

// OnRelayDeleted purges in-RAM tracking and pending buckets for a deleted relay.
func (m *HealthMonitor) OnRelayDeleted(relayID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sideTrack, relayID+":A")
	delete(m.sideTrack, relayID+":B")
	for k := range m.pendingBuckets {
		if k.relayID == relayID {
			delete(m.pendingBuckets, k)
		}
	}
}

func parseMonitoringRange(raw string) (rangeKey string, duration time.Duration, stepSec int64) {
	switch raw {
	case "1h":
		return "1h", time.Hour, 60
	case "6h":
		return "6h", 6 * time.Hour, 300
	case "7d":
		return "7d", 7 * 24 * time.Hour, 14400
	default:
		return "24h", 24 * time.Hour, 1800
	}
}

type bucketAccumulator struct {
	bucketTS      int64
	samplesTotal  int
	samplesOnline int
	rttSumMs      float64
	rttCount      int
	rttMinMs      float64
	rttMaxMs      float64
	jitterSumMs   float64
	jitterCount   int
	rxDataPkts    int64
	lostPkts      int64
	roamCount     int64
	rxBytes       int64
	txBytes       int64
}

func (acc *bucketAccumulator) merge(b store.HealthBucket) {
	acc.samplesTotal += b.SamplesTotal
	acc.samplesOnline += b.SamplesOnline
	if b.RttCount > 0 {
		acc.rttSumMs += b.RttSumMs
		acc.rttCount += b.RttCount
		if b.RttMinMs >= 0 && (acc.rttMinMs < 0 || b.RttMinMs < acc.rttMinMs) {
			acc.rttMinMs = b.RttMinMs
		}
		if b.RttMaxMs >= 0 && (acc.rttMaxMs < 0 || b.RttMaxMs > acc.rttMaxMs) {
			acc.rttMaxMs = b.RttMaxMs
		}
	}
	if b.JitterCount > 0 {
		acc.jitterSumMs += b.JitterSumMs
		acc.jitterCount += b.JitterCount
	}
	acc.rxDataPkts += b.RxDataPkts
	acc.lostPkts += b.LostPkts
	acc.roamCount += b.RoamCount
	acc.rxBytes += b.RxBytes
	acc.txBytes += b.TxBytes
}

func (acc *bucketAccumulator) toPoint() HealthBucketPoint {
	pt := HealthBucketPoint{
		BucketTS:      acc.bucketTS,
		SamplesTotal:  acc.samplesTotal,
		SamplesOnline: acc.samplesOnline,
		AvgRttMs:      -1,
		MinRttMs:      -1,
		MaxRttMs:      -1,
		AvgJitterMs:   -1,
		LossPct:       -1,
		RxDataPkts:    acc.rxDataPkts,
		LostPkts:      acc.lostPkts,
		RoamCount:     acc.roamCount,
		RxBytes:       acc.rxBytes,
		TxBytes:       acc.txBytes,
	}
	if acc.rttCount > 0 {
		pt.AvgRttMs = roundOneDecimal(acc.rttSumMs / float64(acc.rttCount))
		pt.MinRttMs = roundOneDecimal(acc.rttMinMs)
		pt.MaxRttMs = roundOneDecimal(acc.rttMaxMs)
	}
	if acc.jitterCount > 0 {
		pt.AvgJitterMs = roundOneDecimal(acc.jitterSumMs / float64(acc.jitterCount))
	}
	if total := acc.rxDataPkts + acc.lostPkts; total > 0 {
		pt.LossPct = roundTwoDecimals(float64(acc.lostPkts) * 100.0 / float64(total))
	}
	return pt
}

// BuildHealthReport merges persisted SQLite buckets, unflushed RAM buckets, live Engine stats,
// and outage records into a strictly Zero-Knowledge report for the requested timeframe.
func (m *HealthMonitor) BuildHealthReport(rangeRaw, relayIDFilter string, now time.Time) (*HealthReport, error) {
	rangeKey, dur, stepSec := parseMonitoringRange(rangeRaw)
	nowUnix := now.Unix()
	sinceTs := ((now.Add(-dur).Unix()) / stepSec) * stepSec

	relays, err := m.store.ListRelays()
	if err != nil {
		return nil, err
	}
	if relayIDFilter != "" {
		filtered := make([]store.RelayRecord, 0, 1)
		for _, r := range relays {
			if r.ID == relayIDFilter {
				filtered = append(filtered, r)
			}
		}
		relays = filtered
	}

	persistedBuckets, err := m.store.QueryAggregatedHealthBuckets(sinceTs, stepSec, relayIDFilter)
	if err != nil {
		return nil, err
	}

	outages, err := m.store.QueryOutages(sinceTs, relayIDFilter, 500)
	if err != nil {
		return nil, err
	}

	// Fill live duration on ongoing outages for response convenience
	for i := range outages {
		if outages[i].EndedAt == 0 {
			d := nowUnix - outages[i].StartedAt
			if d < 1 {
				d = 1
			}
			outages[i].DurationSec = d
		}
	}

	// Merge persisted buckets with in-RAM pending buckets
	sideBuckets := make(map[string]map[int64]*bucketAccumulator)
	mergeBucket := func(b store.HealthBucket) {
		slotTS := (b.BucketTS / stepSec) * stepSec
		if slotTS < sinceTs {
			return
		}
		key := b.RelayID + ":" + b.Side
		mSlots, ok := sideBuckets[key]
		if !ok {
			mSlots = make(map[int64]*bucketAccumulator)
			sideBuckets[key] = mSlots
		}
		acc, ok := mSlots[slotTS]
		if !ok {
			acc = &bucketAccumulator{bucketTS: slotTS, rttMinMs: -1, rttMaxMs: -1}
			mSlots[slotTS] = acc
		}
		acc.merge(b)
	}

	for _, b := range persistedBuckets {
		mergeBucket(b)
	}

	// Copy in-RAM tracking state & pending buckets under lock
	seenCopy := make(map[string]bool)
	m.mu.Lock()
	m.seedFromStoreLocked()
	for k, ms := range m.sideTrack {
		if ms.everSeen {
			seenCopy[k] = true
		}
	}
	for _, pb := range m.pendingBuckets {
		if relayIDFilter != "" && pb.RelayID != relayIDFilter {
			continue
		}
		mergeBucket(*pb)
	}
	m.mu.Unlock()

	// Group outages per relay:side
	sideOutages := make(map[string][]store.OutageEvent)
	for _, ev := range outages {
		k := ev.RelayID + ":" + ev.Side
		sideOutages[k] = append(sideOutages[k], ev)
	}

	allLive := m.engine.AllStats()
	sidesOut := make([]RelaySideHealth, 0, len(relays)*2)

	for _, rec := range relays {
		live, ok := allLive[rec.ID]
		if !ok {
			live = EmptyRelayStats(DiagRelayDisabled)
		}

		for _, side := range []string{"A", "B"} {
			key := rec.ID + ":" + side

			var lastSeenStr string
			var curRtt, curJitter, curLoss float64
			if side == "A" {
				lastSeenStr = live.SideALastSeen
				curRtt = live.SideARttMs
				curJitter = live.SideAJitterMs
				curLoss = live.SideALossPct
			} else {
				lastSeenStr = live.SideBLastSeen
				curRtt = live.SideBRttMs
				curJitter = live.SideBJitterMs
				curLoss = live.SideBLossPct
			}

			online := false
			if rec.Enabled && lastSeenStr != "" {
				if t, parseErr := time.Parse(time.RFC3339, lastSeenStr); parseErr == nil {
					online = now.Sub(t) <= SideOnlineThreshold
				}
			}

			// Collect sorted bucket points and aggregate window totals
			var slotList []*bucketAccumulator
			if mSlots, exists := sideBuckets[key]; exists {
				slotList = make([]*bucketAccumulator, 0, len(mSlots))
				for _, acc := range mSlots {
					slotList = append(slotList, acc)
				}
				sort.Slice(slotList, func(i, j int) bool {
					return slotList[i].bucketTS < slotList[j].bucketTS
				})
			}

			points := make([]HealthBucketPoint, 0, len(slotList))
			var totalSamples, onlineSamples int
			var rttSum, jitterSum float64
			var rttCount, jitterCount int
			rttMin := -1.0
			rttMax := -1.0
			var rxData, lostPkts, roams, rxBytes, txBytes int64

			for _, acc := range slotList {
				points = append(points, acc.toPoint())
				totalSamples += acc.samplesTotal
				onlineSamples += acc.samplesOnline
				if acc.rttCount > 0 {
					rttSum += acc.rttSumMs
					rttCount += acc.rttCount
					if acc.rttMinMs >= 0 && (rttMin < 0 || acc.rttMinMs < rttMin) {
						rttMin = acc.rttMinMs
					}
					if acc.rttMaxMs >= 0 && (rttMax < 0 || acc.rttMaxMs > rttMax) {
						rttMax = acc.rttMaxMs
					}
				}
				if acc.jitterCount > 0 {
					jitterSum += acc.jitterSumMs
					jitterCount += acc.jitterCount
				}
				rxData += acc.rxDataPkts
				lostPkts += acc.lostPkts
				roams += acc.roamCount
				rxBytes += acc.rxBytes
				txBytes += acc.txBytes
			}

			everSeen := seenCopy[key] || online || onlineSamples > 0 || lastSeenStr != ""

			uptimePct := -1.0
			if totalSamples > 0 {
				uptimePct = roundTwoDecimals(float64(onlineSamples) * 100.0 / float64(totalSamples))
			} else if online {
				uptimePct = 100.0
			}

			avgRtt := -1.0
			if rttCount > 0 {
				avgRtt = roundOneDecimal(rttSum / float64(rttCount))
				rttMin = roundOneDecimal(rttMin)
				rttMax = roundOneDecimal(rttMax)
			} else if curRtt >= 0 {
				avgRtt = curRtt
				rttMin = curRtt
				rttMax = curRtt
			}

			avgJitter := -1.0
			if jitterCount > 0 {
				avgJitter = roundOneDecimal(jitterSum / float64(jitterCount))
			} else if curJitter >= 0 {
				avgJitter = curJitter
			}

			lossPct := -1.0
			if rxData+lostPkts > 0 {
				lossPct = roundTwoDecimals(float64(lostPkts) * 100.0 / float64(rxData+lostPkts))
			} else if curLoss >= 0 {
				lossPct = curLoss
			}

			// Outage summary clamped to [sinceTs, nowUnix]
			evList := sideOutages[key]
			outageCount := len(evList)
			var totalDown, longestDown, lastDownAt, ongoingSec int64
			for _, ev := range evList {
				if ev.StartedAt > lastDownAt {
					lastDownAt = ev.StartedAt
				}
				endTs := ev.EndedAt
				if endTs == 0 {
					endTs = nowUnix
					if d := nowUnix - ev.StartedAt; d > ongoingSec {
						ongoingSec = d
					}
				}
				clampedStart := ev.StartedAt
				if clampedStart < sinceTs {
					clampedStart = sinceTs
				}
				clampedEnd := endTs
				if clampedEnd > nowUnix {
					clampedEnd = nowUnix
				}
				if clampedEnd > clampedStart {
					durSec := clampedEnd - clampedStart
					totalDown += durSec
					if durSec > longestDown {
						longestDown = durSec
					}
				}
			}

			sidesOut = append(sidesOut, RelaySideHealth{
				RelayID:          rec.ID,
				Side:             side,
				Enabled:          rec.Enabled,
				Online:           online,
				EverSeen:         everSeen,
				LastSeen:         lastSeenStr,
				CurrentRttMs:     curRtt,
				CurrentJitterMs:  curJitter,
				CurrentLossPct:   curLoss,
				UptimePct:        uptimePct,
				SamplesTotal:     totalSamples,
				SamplesOnline:    onlineSamples,
				AvgRttMs:         avgRtt,
				MinRttMs:         rttMin,
				MaxRttMs:         rttMax,
				AvgJitterMs:      avgJitter,
				LossPct:          lossPct,
				RxDataPkts:       rxData,
				LostPkts:         lostPkts,
				RoamCount:        roams,
				RxBytes:          rxBytes,
				TxBytes:          txBytes,
				OutageCount:      outageCount,
				TotalDowntimeSec: totalDown,
				LongestOutageSec: longestDown,
				LastDownAt:       lastDownAt,
				OngoingOutageSec: ongoingSec,
				Buckets:          points,
			})
		}
	}

	return &HealthReport{
		Range:              rangeKey,
		SinceTS:            sinceTs,
		NowTS:              nowUnix,
		BucketSec:          stepSec,
		OnlineThresholdSec: int64(SideOnlineThreshold.Seconds()),
		Sides:              sidesOut,
		Outages:            outages,
	}, nil
}
