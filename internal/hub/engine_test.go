package hub

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"wg-panel/internal/store"
)

func reserveFreePort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("reserve UDP port: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return port
}

func makeIPv4ICMP(src, dst [4]byte, icmpType byte, id uint16, ttl byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = ttl
	pkt[9] = 1 // ICMP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))

	pkt[20] = icmpType
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], 1)
	binary.BigEndian.PutUint16(pkt[22:24], ipChecksum(pkt[20:]))
	return pkt
}

func TestACLRouterForwardAndStatefulReturn(t *testing.T) {
	acl := NewACLRouter(true, []ACLRule{
		{
			SrcCIDRs: []string{"10.100.0.2/32"},
			DstCIDRs: []string{"192.168.0.111/32"},
		},
	})

	now := time.Now()
	client := netip.MustParseAddr("10.100.0.2")
	allowedSrv := netip.MustParseAddr("192.168.0.111")
	blockedSrv := netip.MustParseAddr("192.168.0.200")

	// Unauthorized destination must be dropped
	if acl.AllowPacket(client, blockedSrv, 6, 50000, 443, now) {
		t.Fatal("expected unauthorized dst 192.168.0.200 to be blocked")
	}

	// Unsolicited reverse packet before forward flow must be dropped
	if acl.AllowPacket(allowedSrv, client, 6, 443, 50000, now) {
		t.Fatal("expected unsolicited reverse packet to be blocked")
	}

	// Allowed forward TCP packet opens stateful return path
	if !acl.AllowPacket(client, allowedSrv, 6, 50000, 443, now) {
		t.Fatal("expected allowed forward packet to pass")
	}
	if !acl.AllowPacket(allowedSrv, client, 6, 443, 50000, now.Add(5*time.Second)) {
		t.Fatal("expected stateful return TCP packet to pass")
	}

	// Allowed forward ICMP Echo opens symmetric ICMP reply path
	if !acl.AllowPacket(client, allowedSrv, 1, 0x1234, 0x1234, now) {
		t.Fatal("expected allowed ICMP echo request to pass")
	}
	if !acl.AllowPacket(allowedSrv, client, 1, 0x1234, 0x1234, now.Add(time.Second)) {
		t.Fatal("expected stateful ICMP echo reply to pass")
	}

	// Non-enforced ACL allows everything
	acl.Update(false, nil)
	if !acl.AllowPacket(client, blockedSrv, 6, 50000, 443, now) {
		t.Fatal("expected allow-all when enforce=false")
	}
}

func TestMemoryRouterTunICMPReplyAndTransitForward(t *testing.T) {
	hubIP := netip.MustParseAddr("10.100.0.254")
	acl := NewACLRouter(true, []ACLRule{
		{SrcCIDRs: []string{"10.100.0.2/32"}, DstCIDRs: []string{"192.168.0.111/32"}},
	})
	rt := newMemoryRouterTun(hubIP, acl, nil)
	defer rt.Close()

	// 1. Ping Hub IP -> ICMP Echo Reply (type=0) returned via Read
	pingHub := makeIPv4ICMP([4]byte{10, 100, 0, 2}, [4]byte{10, 100, 0, 254}, 8, 0x42, 64)
	if _, err := rt.Write([][]byte{pingHub}, 0); err != nil {
		t.Fatalf("Write pingHub: %v", err)
	}
	outBuf := make([]byte, 1500)
	sizes := []int{0}
	n, err := rt.Read([][]byte{outBuf}, sizes, 0)
	if err != nil || n != 1 || sizes[0] != 28 {
		t.Fatalf("expected 28-byte ICMP reply, got n=%d size=%d err=%v", n, sizes[0], err)
	}
	if outBuf[20] != 0 || outBuf[15] != 254 || outBuf[19] != 2 {
		t.Fatalf("unexpected ICMP reply header: type=%d srcLast=%d dstLast=%d", outBuf[20], outBuf[15], outBuf[19])
	}

	// 2. Allowed transit packet -> forwarded with TTL decremented
	transitOK := makeIPv4ICMP([4]byte{10, 100, 0, 2}, [4]byte{192, 168, 0, 111}, 8, 0x77, 64)
	_, _ = rt.Write([][]byte{transitOK}, 0)
	n, err = rt.Read([][]byte{outBuf}, sizes, 0)
	if err != nil || n != 1 || outBuf[8] != 63 {
		t.Fatalf("expected forwarded packet with TTL=63, got n=%d ttl=%d err=%v", n, outBuf[8], err)
	}

	// 3. Denied transit packet -> dropped & counter incremented
	transitDeny := makeIPv4ICMP([4]byte{10, 100, 0, 2}, [4]byte{192, 168, 0, 222}, 8, 0x88, 64)
	_, _ = rt.Write([][]byte{transitDeny}, 0)
	if rt.aclDroppedPackets.Load() != 1 || rt.forwardedPackets.Load() != 1 || rt.icmpReplies.Load() != 1 {
		t.Fatalf("unexpected counters: fwd=%d drop=%d icmp=%d",
			rt.forwardedPackets.Load(), rt.aclDroppedPackets.Load(), rt.icmpReplies.Load())
	}
}

func TestHubEngineStartSyncStatusAndStop(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	_, peer1Pub, _ := GenerateKeypair()
	_, peer2Pub, _ := GenerateKeypair()
	port := reserveFreePort(t)

	eng := NewEngine()
	defer eng.Stop()

	cfg := HubRuntimeConfig{
		Enabled:    true,
		ListenPort: port,
		HubIP:      ComputeDefaultHubIP("10.100.0.0/24"),
		VPNCidr:    "10.100.0.0/24",
		PrivateKey: priv,
		PublicKey:  pub,
		EnforceACL: true,
		Peers: []PeerConfig{
			{NodeID: "hub-1", PublicKey: peer1Pub, AllowedIPs: []string{"10.100.0.1/32", "192.168.0.0/23"}},
		},
		ACLRules: []ACLRule{
			{SrcCIDRs: []string{"10.100.0.2/32"}, DstCIDRs: []string{"192.168.0.111/32"}},
		},
	}
	if err := eng.Start(cfg); err != nil {
		t.Fatalf("Engine.Start failed: %v", err)
	}

	st := eng.Status()
	if !st.Running || st.PublicKey != pub || st.HubIP != "10.100.0.254" || st.PeerCount != 1 {
		t.Fatalf("unexpected initial hub status: %+v", st)
	}

	// Live sync adding 2nd peer
	cfg.Peers = append(cfg.Peers, PeerConfig{
		NodeID: "client-1", PublicKey: peer2Pub, AllowedIPs: []string{"10.100.0.2/32"},
	})
	if err := eng.Sync(cfg); err != nil {
		t.Fatalf("Engine.Sync failed: %v", err)
	}
	st2 := eng.Status()
	if st2.PeerCount != 2 {
		t.Fatalf("expected 2 peers after Sync, got %d", st2.PeerCount)
	}

	eng.Stop()
	if eng.Status().Running {
		t.Fatal("expected Running=false after Stop")
	}
}

func TestFlowTrackerPairingBlockedAndPersistence(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ft := NewFlowTracker()
	now := time.Now()
	branchIP := netip.MustParseAddr("192.168.10.25")
	erpIP := netip.MustParseAddr("192.168.0.111")
	blockedIP := netip.MustParseAddr("192.168.0.222")

	// Ephemeral port 50100 -> 443 request + reply
	ft.RecordPacket(branchIP, erpIP, 6, 50100, 443, 120, false, now)
	ft.RecordPacket(erpIP, branchIP, 6, 443, 50100, 1400, false, now.Add(time.Second))
	// Second ephemeral port 50101 -> 443 collapses into SAME canonical (src, dst, tcp, 443) flow
	ft.RecordPacket(branchIP, erpIP, 6, 50101, 443, 80, false, now.Add(2*time.Second))
	// Blocked ACL attempt
	ft.RecordPacket(branchIP, blockedIP, 6, 50200, 22, 60, true, now.Add(3*time.Second))
	// ICMP ping + reply collapses dstPort to 0
	ft.RecordPacket(branchIP, erpIP, 1, 0x22, 0x22, 84, false, now.Add(4*time.Second))
	ft.RecordPacket(erpIP, branchIP, 1, 0x22, 0x22, 84, false, now.Add(4*time.Second))

	eng := NewEngine()
	eng.SetStore(st)
	eng.flows = ft

	// Live query before flush sees RAM pending flows
	repLive, err := eng.QueryFlows("24h", store.HubFlowFilter{}, now.Add(5*time.Second))
	if err != nil {
		t.Fatalf("QueryFlows live failed: %v", err)
	}
	if repLive.TotalFlows != 3 || repLive.BlockedFlows != 1 {
		t.Fatalf("expected 3 flows (1 blocked), got %+v", repLive)
	}
	if repLive.Flows[0].DstPort != 443 || repLive.Flows[0].TxBytes != 200 || repLive.Flows[0].RxBytes != 1400 {
		t.Fatalf("unexpected TCP 443 flow aggregation: %+v", repLive.Flows[0])
	}

	// Flush to SQLite and query again -> counts must NOT double!
	if err := eng.FlushFlows(); err != nil {
		t.Fatalf("FlushFlows failed: %v", err)
	}
	repDisk, err := eng.QueryFlows("24h", store.HubFlowFilter{}, now.Add(5*time.Second))
	if err != nil || repDisk.TotalFlows != 3 || repDisk.Flows[0].TotalBytes != 1600 {
		t.Fatalf("unexpected post-flush flow report: %+v err=%v", repDisk, err)
	}

	// Filter blocked-only
	repBlk, err := eng.QueryFlows("24h", store.HubFlowFilter{BlockedFilter: "blocked"}, now.Add(5*time.Second))
	if err != nil || len(repBlk.Flows) != 1 || repBlk.Flows[0].DstPort != 22 {
		t.Fatalf("unexpected blocked filter result: %+v err=%v", repBlk, err)
	}
}
