package hub

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wg-panel/internal/store"
)

const (
	flowSessionTTL      = 120 * time.Second
	maxFlowSessions     = 16384
	maxPendingFlows     = 4096
	flowBucketGranSec   = int64(3600) // 1-hour SQLite buckets
	FlowRetentionWindow = 7 * 24 * time.Hour
)

type flowAggKey struct {
	bucketTS int64
	srcIP    netip.Addr
	dstIP    netip.Addr
	proto    uint8
	dstPort  uint16
	blocked  bool
}

type flowMergeKey struct {
	srcIP   string
	dstIP   string
	proto   int
	dstPort int
	blocked bool
}

type flowSessionEntry struct {
	canonSrc  netip.Addr
	canonDst  netip.Addr
	proto     uint8
	canonPort uint16
	expiresAt time.Time
}

// FlowItem is the JSON flow entry returned by GET /api/hub/flows.
type FlowItem struct {
	SrcIP        string `json:"srcIp"`
	DstIP        string `json:"dstIp"`
	Proto        int    `json:"proto"`
	Protocol     string `json:"protocol"`
	DstPort      int    `json:"dstPort"`
	Blocked      bool   `json:"blocked"`
	TxBytes      int64  `json:"txBytes"`
	RxBytes      int64  `json:"rxBytes"`
	TotalBytes   int64  `json:"totalBytes"`
	TxPackets    int64  `json:"txPackets"`
	RxPackets    int64  `json:"rxPackets"`
	TotalPackets int64  `json:"totalPackets"`
	FirstSeen    int64  `json:"firstSeen"`
	LastSeen     int64  `json:"lastSeen"`
}

// HubFlowsReport is the response payload for GET /api/hub/flows.
type HubFlowsReport struct {
	Range        string     `json:"range"`
	SinceTS      int64      `json:"sinceTs"`
	NowTS        int64      `json:"nowTs"`
	TotalFlows   int        `json:"totalFlows"`
	BlockedFlows int        `json:"blockedFlows"`
	TotalBytes   int64      `json:"totalBytes"`
	TotalPackets int64      `json:"totalPackets"`
	Flows        []FlowItem `json:"flows"`
}

// ProtoName converts an IPv4 protocol number into a readable short label.
func ProtoName(proto int) string {
	switch proto {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	default:
		return strconv.Itoa(proto)
	}
}

// ParseProtoFilter parses query param values ("tcp", "udp", "icmp", or numeric).
func ParseProtoFilter(raw string) int {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return 0
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	default:
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 && n <= 255 {
			return n
		}
		return 0
	}
}

func isCommonServerPort(p uint16) bool {
	if p > 0 && p < 1024 {
		return true
	}
	switch p {
	case 1433, 3000, 3306, 3389, 5432, 6379, 8000, 8080, 8291, 8443, 8728, 8729, 9000:
		return true
	default:
		return false
	}
}

// FlowTracker performs bounded, in-memory L3/L4 request/reply pairing and hourly
// byte/packet aggregation per (srcIP, dstIP, proto, dstPort, blocked) for VPS Hub mode.
type FlowTracker struct {
	mu       sync.Mutex
	sessions map[flowKey]flowSessionEntry
	pending  map[flowAggKey]*store.HubFlowRecord
}

func NewFlowTracker() *FlowTracker {
	return &FlowTracker{
		sessions: make(map[flowKey]flowSessionEntry),
		pending:  make(map[flowAggKey]*store.HubFlowRecord),
	}
}

// RecordPacket classifies one IPv4 packet inside the VPS Hub and updates byte/packet counters.
func (ft *FlowTracker) RecordPacket(srcIP, dstIP netip.Addr, proto uint8, srcPort, dstPort uint16, pktLen int, blocked bool, now time.Time) {
	if !srcIP.Is4() || !dstIP.Is4() || pktLen <= 0 {
		return
	}
	nowUnix := now.Unix()
	bucketTS := (nowUnix / flowBucketGranSec) * flowBucketGranSec

	// ICMP flows collapse Echo ID so all pings between same IP pair share 1 row with dstPort=0.
	aggDstPort := dstPort
	if proto == 1 {
		aggDstPort = 0
	}

	ft.mu.Lock()
	defer ft.mu.Unlock()

	if blocked {
		ft.addPendingLocked(flowAggKey{
			bucketTS: bucketTS,
			srcIP:    srcIP,
			dstIP:    dstIP,
			proto:    proto,
			dstPort:  aggDstPort,
			blocked:  true,
		}, pktLen, false, nowUnix)
		return
	}

	fwdKey := flowKey{src: srcIP, dst: dstIP, proto: proto, srcPort: srcPort, dstPort: dstPort}
	revKey := flowKey{src: dstIP, dst: srcIP, proto: proto, srcPort: dstPort, dstPort: srcPort}

	// 1. Check if packet is a reply belonging to an existing tracked session
	if sess, ok := ft.sessions[revKey]; ok && now.Before(sess.expiresAt) {
		sess.expiresAt = now.Add(flowSessionTTL)
		ft.sessions[revKey] = sess
		if srcIP == sess.canonDst && dstIP == sess.canonSrc {
			// Server -> Client reply (Download / rxBytes)
			ft.addPendingLocked(flowAggKey{
				bucketTS: bucketTS,
				srcIP:    sess.canonSrc,
				dstIP:    sess.canonDst,
				proto:    sess.proto,
				dstPort:  sess.canonPort,
				blocked:  false,
			}, pktLen, true, nowUnix)
			return
		}
		// Client -> Server forward packet (Upload / txBytes)
		ft.addPendingLocked(flowAggKey{
			bucketTS: bucketTS,
			srcIP:    sess.canonSrc,
			dstIP:    sess.canonDst,
			proto:    sess.proto,
			dstPort:  sess.canonPort,
			blocked:  false,
		}, pktLen, false, nowUnix)
		return
	}

	// 2. Check forward key (in case packet matches initiator side directly)
	if sess, ok := ft.sessions[fwdKey]; ok && now.Before(sess.expiresAt) {
		sess.expiresAt = now.Add(flowSessionTTL)
		ft.sessions[fwdKey] = sess
		isReply := srcIP == sess.canonDst && dstIP == sess.canonSrc
		ft.addPendingLocked(flowAggKey{
			bucketTS: bucketTS,
			srcIP:    sess.canonSrc,
			dstIP:    sess.canonDst,
			proto:    sess.proto,
			dstPort:  sess.canonPort,
			blocked:  false,
		}, pktLen, isReply, nowUnix)
		return
	}

	// 3. New session: apply mid-stream server-reply heuristic only for TCP/UDP replies
	isMidStreamReply := false
	canonSrc, canonDst := srcIP, dstIP
	canonPort := aggDstPort
	if (proto == 6 || proto == 17) && isCommonServerPort(srcPort) && dstPort >= 32768 && !isCommonServerPort(dstPort) {
		isMidStreamReply = true
		canonSrc, canonDst = dstIP, srcIP
		canonPort = srcPort
	}

	ft.putSessionLocked(fwdKey, flowSessionEntry{
		canonSrc:  canonSrc,
		canonDst:  canonDst,
		proto:     proto,
		canonPort: canonPort,
		expiresAt: now.Add(flowSessionTTL),
	}, now)
	ft.putSessionLocked(revKey, flowSessionEntry{
		canonSrc:  canonSrc,
		canonDst:  canonDst,
		proto:     proto,
		canonPort: canonPort,
		expiresAt: now.Add(flowSessionTTL),
	}, now)

	ft.addPendingLocked(flowAggKey{
		bucketTS: bucketTS,
		srcIP:    canonSrc,
		dstIP:    canonDst,
		proto:    proto,
		dstPort:  canonPort,
		blocked:  false,
	}, pktLen, isMidStreamReply, nowUnix)
}

func (ft *FlowTracker) putSessionLocked(k flowKey, entry flowSessionEntry, now time.Time) {
	if len(ft.sessions) >= maxFlowSessions {
		for sk, sv := range ft.sessions {
			if now.After(sv.expiresAt) {
				delete(ft.sessions, sk)
			}
		}
		if len(ft.sessions) >= maxFlowSessions {
			removed := 0
			for sk := range ft.sessions {
				delete(ft.sessions, sk)
				removed++
				if removed >= 1024 {
					break
				}
			}
		}
	}
	ft.sessions[k] = entry
}

func (ft *FlowTracker) addPendingLocked(k flowAggKey, pktLen int, isReply bool, nowUnix int64) {
	rec, ok := ft.pending[k]
	if !ok {
		if len(ft.pending) >= maxPendingFlows {
			// Guard RAM on 512MB VPS against port-scan floods
			return
		}
		rec = &store.HubFlowRecord{
			BucketTS:  k.bucketTS,
			SrcIP:     k.srcIP.String(),
			DstIP:     k.dstIP.String(),
			Proto:     int(k.proto),
			DstPort:   int(k.dstPort),
			Blocked:   k.blocked,
			FirstSeen: nowUnix,
			LastSeen:  nowUnix,
		}
		ft.pending[k] = rec
	}
	if isReply {
		rec.RxBytes += int64(pktLen)
		rec.RxPackets++
	} else {
		rec.TxBytes += int64(pktLen)
		rec.TxPackets++
	}
	if nowUnix < rec.FirstSeen {
		rec.FirstSeen = nowUnix
	}
	if nowUnix > rec.LastSeen {
		rec.LastSeen = nowUnix
	}
}

// DrainPending swaps out all unflushed hourly flow records for SQLite persistence.
func (ft *FlowTracker) DrainPending() []store.HubFlowRecord {
	ft.mu.Lock()
	if len(ft.pending) == 0 {
		ft.mu.Unlock()
		return nil
	}
	out := make([]store.HubFlowRecord, 0, len(ft.pending))
	for _, rec := range ft.pending {
		out = append(out, *rec)
	}
	ft.pending = make(map[flowAggKey]*store.HubFlowRecord)
	ft.mu.Unlock()
	return out
}

// SnapshotPending returns a read-only copy of unflushed buckets at or after sinceTs.
func (ft *FlowTracker) SnapshotPending(sinceTs int64) []store.HubFlowRecord {
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if len(ft.pending) == 0 {
		return nil
	}
	out := make([]store.HubFlowRecord, 0, len(ft.pending))
	for _, rec := range ft.pending {
		if rec.BucketTS >= sinceTs {
			out = append(out, *rec)
		}
	}
	return out
}

// Reset wipes in-memory sessions and pending flows (e.g. when returning to zero_knowledge mode).
func (ft *FlowTracker) Reset() {
	ft.mu.Lock()
	ft.sessions = make(map[flowKey]flowSessionEntry)
	ft.pending = make(map[flowAggKey]*store.HubFlowRecord)
	ft.mu.Unlock()
}

func parseFlowRange(raw string) (string, time.Duration) {
	switch strings.TrimSpace(raw) {
	case "1h":
		return "1h", time.Hour
	case "6h":
		return "6h", 6 * time.Hour
	case "7d":
		return "7d", 7 * 24 * time.Hour
	default:
		return "24h", 24 * time.Hour
	}
}

func matchesFlowFilter(r store.HubFlowRecord, f store.HubFlowFilter) bool {
	if src := strings.TrimSpace(f.SrcIP); src != "" && r.SrcIP != src {
		return false
	}
	if dst := strings.TrimSpace(f.DstIP); dst != "" && r.DstIP != dst {
		return false
	}
	if f.DstPort > 0 && r.DstPort != f.DstPort {
		return false
	}
	if f.Proto > 0 && r.Proto != f.Proto {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(f.BlockedFilter)) {
	case "allowed":
		if r.Blocked {
			return false
		}
	case "blocked":
		if !r.Blocked {
			return false
		}
	}
	return true
}

func mergeFlowRecords(persisted, pending []store.HubFlowRecord, f store.HubFlowFilter) []FlowItem {
	merged := make(map[flowMergeKey]*FlowItem, len(persisted)+len(pending))
	add := func(r store.HubFlowRecord) {
		if !matchesFlowFilter(r, f) {
			return
		}
		mk := flowMergeKey{
			srcIP:   r.SrcIP,
			dstIP:   r.DstIP,
			proto:   r.Proto,
			dstPort: r.DstPort,
			blocked: r.Blocked,
		}
		it, ok := merged[mk]
		if !ok {
			it = &FlowItem{
				SrcIP:     r.SrcIP,
				DstIP:     r.DstIP,
				Proto:     r.Proto,
				Protocol:  ProtoName(r.Proto),
				DstPort:   r.DstPort,
				Blocked:   r.Blocked,
				FirstSeen: r.FirstSeen,
				LastSeen:  r.LastSeen,
			}
			merged[mk] = it
		}
		it.TxBytes += r.TxBytes
		it.RxBytes += r.RxBytes
		it.TotalBytes = it.TxBytes + it.RxBytes
		it.TxPackets += r.TxPackets
		it.RxPackets += r.RxPackets
		it.TotalPackets = it.TxPackets + it.RxPackets
		if r.FirstSeen > 0 && (it.FirstSeen == 0 || r.FirstSeen < it.FirstSeen) {
			it.FirstSeen = r.FirstSeen
		}
		if r.LastSeen > it.LastSeen {
			it.LastSeen = r.LastSeen
		}
	}

	for _, r := range persisted {
		add(r)
	}
	for _, r := range pending {
		add(r)
	}

	out := make([]FlowItem, 0, len(merged))
	for _, it := range merged {
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TotalBytes != out[j].TotalBytes {
			return out[i].TotalBytes > out[j].TotalBytes
		}
		return out[i].LastSeen > out[j].LastSeen
	})

	limit := f.Limit
	if limit <= 0 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
