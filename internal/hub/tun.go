package hub

import (
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	defaultHubMTU    = 1420
	hubInboundBufCap = 2048
)

// memoryRouterTun implements wireguard-go's tun.Device strictly in userspace memory
// (zero kernel TUN, zero root/CAP_NET_ADMIN). Decrypted IPv4 packets from peers are
// checked against ACLRouter and fed back into WireGuard for cryptokey-routed forwarding,
// and ICMP Echo Requests addressed to hubIP receive direct ICMP Echo Replies.
type memoryRouterTun struct {
	hubIP     netip.Addr
	mtu       int
	acl       *ACLRouter
	flows     *FlowTracker
	inboundCh chan []byte
	events    chan tun.Event
	closeCh   chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool

	forwardedPackets  atomic.Uint64
	aclDroppedPackets atomic.Uint64
	icmpReplies       atomic.Uint64
}

func newMemoryRouterTun(hubIP netip.Addr, acl *ACLRouter, flows *FlowTracker) *memoryRouterTun {
	ev := make(chan tun.Event, 4)
	ev <- tun.EventUp
	return &memoryRouterTun{
		hubIP:     hubIP,
		mtu:       defaultHubMTU,
		acl:       acl,
		flows:     flows,
		inboundCh: make(chan []byte, hubInboundBufCap),
		events:    ev,
		closeCh:   make(chan struct{}),
	}
}

func (t *memoryRouterTun) File() *os.File { return nil }

func (t *memoryRouterTun) Name() (string, error) { return "wgp-hub0", nil }

func (t *memoryRouterTun) MTU() (int, error) { return t.mtu, nil }

func (t *memoryRouterTun) Events() <-chan tun.Event { return t.events }

func (t *memoryRouterTun) BatchSize() int { return 1 }

func (t *memoryRouterTun) Close() error {
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		close(t.closeCh)
		close(t.events)
	})
	return nil
}

func (t *memoryRouterTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 || len(sizes) == 0 {
		return 0, nil
	}
	select {
	case <-t.closeCh:
		return 0, os.ErrClosed
	case pkt := <-t.inboundCh:
		if offset >= len(bufs[0]) {
			return 0, nil
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}

func (t *memoryRouterTun) Write(bufs [][]byte, offset int) (int, error) {
	if t.closed.Load() {
		return 0, os.ErrClosed
	}
	now := time.Now()
	written := 0
	for _, buf := range bufs {
		if offset >= len(buf) {
			continue
		}
		t.handleDecryptedPacket(buf[offset:], now)
		written++
	}
	return written, nil
}

func (t *memoryRouterTun) handleDecryptedPacket(pkt []byte, now time.Time) {
	if len(pkt) < 20 {
		return
	}
	// IPv4 only
	if pkt[0]>>4 != 4 {
		return
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen >= ihl && totalLen <= len(pkt) {
		pkt = pkt[:totalLen]
	}

	var srcBytes, dstBytes [4]byte
	copy(srcBytes[:], pkt[12:16])
	copy(dstBytes[:], pkt[16:20])
	srcIP := netip.AddrFrom4(srcBytes)
	dstIP := netip.AddrFrom4(dstBytes)
	proto := pkt[9]

	// 1. Packet addressed directly to VPS Hub IP -> reply to ICMP Echo Request
	if t.hubIP.IsValid() && dstIP == t.hubIP {
		if proto == 1 && len(pkt) >= ihl+8 && pkt[ihl] == 8 {
			reply := buildICMPEchoReply(pkt, ihl)
			t.enqueue(reply)
			t.icmpReplies.Add(1)
		}
		return
	}

	// 2. Extract L4 ports / ICMP ID for stateful ACL evaluation
	var srcPort, dstPort uint16
	switch proto {
	case 6, 17: // TCP / UDP
		if len(pkt) >= ihl+4 {
			srcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
			dstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		}
	case 1: // ICMP: use Echo Identifier symmetrically
		if len(pkt) >= ihl+8 {
			id := binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6])
			srcPort = id
			dstPort = id
		}
	}

	if t.acl != nil && !t.acl.AllowPacket(srcIP, dstIP, proto, srcPort, dstPort, now) {
		if t.flows != nil {
			t.flows.RecordPacket(srcIP, dstIP, proto, srcPort, dstPort, len(pkt), true, now)
		}
		t.aclDroppedPackets.Add(1)
		return
	}

	if t.flows != nil {
		t.flows.RecordPacket(srcIP, dstIP, proto, srcPort, dstPort, len(pkt), false, now)
	}

	// 3. Decrement IPv4 TTL and forward back into WireGuard cryptokey router
	if pkt[8] <= 1 {
		return
	}
	fwd := make([]byte, len(pkt))
	copy(fwd, pkt)
	fwd[8]--
	fwd[10] = 0
	fwd[11] = 0
	binary.BigEndian.PutUint16(fwd[10:12], ipChecksum(fwd[:ihl]))

	t.enqueue(fwd)
	t.forwardedPackets.Add(1)
}

func (t *memoryRouterTun) enqueue(pkt []byte) {
	select {
	case t.inboundCh <- pkt:
	default:
		// Drop gracefully if ring is full to avoid stalling wireguard-go receive loop
	}
}

func buildICMPEchoReply(req []byte, ihl int) []byte {
	reply := make([]byte, len(req))
	copy(reply, req)

	// Swap src & dst IPv4
	copy(reply[12:16], req[16:20])
	copy(reply[16:20], req[12:16])
	reply[8] = 64 // TTL

	// Recompute IPv4 header checksum
	reply[10] = 0
	reply[11] = 0
	binary.BigEndian.PutUint16(reply[10:12], ipChecksum(reply[:ihl]))

	// Set ICMP Type = 0 (Echo Reply) and recompute ICMP checksum
	reply[ihl] = 0
	reply[ihl+2] = 0
	reply[ihl+3] = 0
	binary.BigEndian.PutUint16(reply[ihl+2:ihl+4], ipChecksum(reply[ihl:]))
	return reply
}

func ipChecksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
