package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func makeWGInit(senderIdx uint32) []byte {
	b := make([]byte, 148)
	b[0] = byte(WGHandshakeInit)
	binary.LittleEndian.PutUint32(b[4:8], senderIdx)
	return b
}

func makeWGResp(senderIdx, receiverIdx uint32) []byte {
	b := make([]byte, 92)
	b[0] = byte(WGHandshakeResp)
	binary.LittleEndian.PutUint32(b[4:8], senderIdx)
	binary.LittleEndian.PutUint32(b[8:12], receiverIdx)
	return b
}

func makeWGData(receiverIdx uint32, body []byte) []byte {
	b := make([]byte, 32+len(body))
	b[0] = byte(WGTransportData)
	binary.LittleEndian.PutUint32(b[4:8], receiverIdx)
	copy(b[16:], body)
	return b
}

func reserveFreeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("reserve port failed: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	_ = c.Close()
	return port
}

func readUDPWithTimeout(t *testing.T, conn *net.UDPConn, timeout time.Duration) ([]byte, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func TestInspectWireGuardPacket(t *testing.T) {
	if typ, idx, ok := InspectWireGuardPacket(makeWGInit(0xAABBCCDD)); !ok || typ != WGHandshakeInit || idx != 0xAABBCCDD {
		t.Fatalf("unexpected Type 1 parse: typ=%d idx=%x ok=%v", typ, idx, ok)
	}
	if typ, idx, ok := InspectWireGuardPacket(makeWGResp(0x1111, 0x2222)); !ok || typ != WGHandshakeResp || idx != 0x2222 {
		t.Fatalf("unexpected Type 2 parse: typ=%d idx=%x ok=%v", typ, idx, ok)
	}
	if typ, idx, ok := InspectWireGuardPacket(makeWGData(0xCAFEBABE, []byte("hello"))); !ok || typ != WGTransportData || idx != 0xCAFEBABE {
		t.Fatalf("unexpected Type 4 parse: typ=%d idx=%x ok=%v", typ, idx, ok)
	}
	// Garbage packet must be rejected
	if _, _, ok := InspectWireGuardPacket([]byte("GET / HTTP/1.1\r\n\r\nnot wireguard data at all")); ok {
		t.Fatal("expected non-WG packet to be rejected")
	}
	// Wrong Type 1 length must be rejected
	badInit := make([]byte, 140)
	badInit[0] = 1
	if _, _, ok := InspectWireGuardPacket(badInit); ok {
		t.Fatal("expected bad Type 1 length to be rejected")
	}
}

func TestDiagnoseRelayVerdicts(t *testing.T) {
	cases := []struct {
		name    string
		enabled bool
		stats   RelayStats
		want    string
	}{
		{"disabled", false, RelayStats{Listening: false}, DiagRelayDisabled},
		{"unbound", true, RelayStats{Listening: false}, DiagSocketNotBound},
		{"no-traffic", true, RelayStats{Listening: true}, DiagNoTraffic},
		{"wait-b", true, RelayStats{Listening: true, SideAConnected: true}, DiagWaitingSideB},
		{"wait-a", true, RelayStats{Listening: true, SideBConnected: true}, DiagWaitingSideA},
		{
			"key-mismatch",
			true,
			RelayStats{Listening: true, SideAConnected: true, SideBConnected: true, SideAInitPackets: 3, SideBInitPackets: 2},
			DiagHandshakeKeyMismatch,
		},
		{
			"connected-handshake",
			true,
			RelayStats{Listening: true, SideAConnected: true, SideBConnected: true, HandshakeVerified: true},
			DiagConnectedE2EE,
		},
		{
			"connected-data",
			true,
			RelayStats{Listening: true, SideAConnected: true, SideBConnected: true, SideADataPackets: 10, SideBDataPackets: 8},
			DiagConnectedE2EE,
		},
	}

	for _, tc := range cases {
		if got := DiagnoseRelay(tc.enabled, tc.stats); got != tc.want {
			t.Errorf("case %s: DiagnoseRelay=%s want=%s", tc.name, got, tc.want)
		}
	}
}

func TestBlindUDPRelayForwardingSpoofResistanceAndRoaming(t *testing.T) {
	portA := reserveFreeUDPPort(t)
	portB := reserveFreeUDPPort(t)
	if portA == portB {
		portB = reserveFreeUDPPort(t)
	}

	eng := NewEngine("127.0.0.1")
	defer eng.Shutdown()

	if err := eng.StartTunnel(TunnelConfig{
		ID:      "tun-1",
		PortA:   portA,
		PortB:   portB,
		Enabled: true,
	}); err != nil {
		t.Fatalf("StartTunnel failed: %v", err)
	}

	relayAddrA := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: portA}
	relayAddrB := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: portB}

	peerA, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peerA: %v", err)
	}
	defer peerA.Close()

	peerB, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peerB: %v", err)
	}
	defer peerB.Close()

	// 1. Peer B registers its endpoint with a keepalive/init packet first
	initFromB := makeWGInit(0x01020304)
	if _, err := peerB.WriteToUDP(initFromB, relayAddrB); err != nil {
		t.Fatalf("peerB write: %v", err)
	}
	time.Sleep(30 * time.Millisecond)

	// 2. Peer A sends Handshake Init -> Peer B must receive exact bytes
	initFromA := makeWGInit(0x10203040)
	if _, err := peerA.WriteToUDP(initFromA, relayAddrA); err != nil {
		t.Fatalf("peerA write: %v", err)
	}
	got, err := readUDPWithTimeout(t, peerB, time.Second)
	if err != nil {
		t.Fatalf("peerB did not receive Type 1: %v", err)
	}
	if !bytes.Equal(got, initFromA) {
		t.Fatal("Type 1 payload mismatch")
	}

	// Small realistic delay before Type 2 response so RTT measurement > 0
	time.Sleep(5 * time.Millisecond)

	// 3. Peer B replies Handshake Response -> Peer A must receive exact bytes
	respFromB := makeWGResp(0x55667788, 0x10203040)
	if _, err := peerB.WriteToUDP(respFromB, relayAddrB); err != nil {
		t.Fatalf("peerB write resp: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerA, time.Second)
	if err != nil {
		t.Fatalf("peerA did not receive Type 2: %v", err)
	}
	if !bytes.Equal(got, respFromB) {
		t.Fatal("Type 2 payload mismatch")
	}

	// 4. Bidirectional Type 4 encrypted transport data
	dataAtoB := makeWGData(0x55667788, []byte("encrypted-payload-a-to-b"))
	if _, err := peerA.WriteToUDP(dataAtoB, relayAddrA); err != nil {
		t.Fatalf("peerA write data: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerB, time.Second)
	if err != nil || !bytes.Equal(got, dataAtoB) {
		t.Fatalf("peerB did not receive Type 4: err=%v", err)
	}

	// 5. Garbage packet & spoofed attacker packet must NOT hijack Peer A!
	attacker, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen attacker: %v", err)
	}
	defer attacker.Close()

	_, _ = attacker.WriteToUDP([]byte("random-udp-scanner-junk-payload-1234567890"), relayAddrA)
	// Attacker tries spoofed Type 4 with wrong receiver_index
	_, _ = attacker.WriteToUDP(makeWGData(0xDEADBEEF, []byte("spoof")), relayAddrA)
	// Attacker tries spoofed Type 1 (Peer B won't reply with matching Type 2!)
	_, _ = attacker.WriteToUDP(makeWGInit(0x99999999), relayAddrA)
	// Drain the forwarded spoofed Type 1 on Peer B (real WireGuard drops it silently)
	_, _ = readUDPWithTimeout(t, peerB, 200*time.Millisecond)

	// Peer B sends data to Peer A -> MUST still arrive at legitimate peerA, NOT attacker!
	dataBtoA := makeWGData(0x10203040, []byte("still-for-real-peerA"))
	if _, err := peerB.WriteToUDP(dataBtoA, relayAddrB); err != nil {
		t.Fatalf("peerB write data: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerA, time.Second)
	if err != nil || !bytes.Equal(got, dataBtoA) {
		t.Fatalf("legitimate peerA was hijacked or missed data! err=%v", err)
	}

	// 6. Verified Roaming: Peer A moves to a new UDP socket and initiates a fresh handshake
	peerARoamed, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen peerARoamed: %v", err)
	}
	defer peerARoamed.Close()

	roamInit := makeWGInit(0x778899AA)
	if _, err := peerARoamed.WriteToUDP(roamInit, relayAddrA); err != nil {
		t.Fatalf("peerARoamed write init: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerB, time.Second)
	if err != nil || !bytes.Equal(got, roamInit) {
		t.Fatalf("peerB did not receive roam Type 1: err=%v", err)
	}

	// Peer B cryptographically approves roam by replying Type 2 with receiver_index=0x778899AA
	roamResp := makeWGResp(0x11223344, 0x778899AA)
	if _, err := peerB.WriteToUDP(roamResp, relayAddrB); err != nil {
		t.Fatalf("peerB write roam resp: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerARoamed, time.Second)
	if err != nil || !bytes.Equal(got, roamResp) {
		t.Fatalf("peerARoamed did not receive promoted Type 2 response: err=%v", err)
	}

	// Subsequent data from Peer B must now go to peerARoamed
	afterRoam := makeWGData(0x778899AA, []byte("post-roam-data"))
	if _, err := peerB.WriteToUDP(afterRoam, relayAddrB); err != nil {
		t.Fatalf("peerB write post-roam: %v", err)
	}
	got, err = readUDPWithTimeout(t, peerARoamed, time.Second)
	if err != nil || !bytes.Equal(got, afterRoam) {
		t.Fatalf("peerARoamed did not receive post-roam data: err=%v", err)
	}

	// 7. Verify enriched RAM telemetry & handshake RTT
	stats := eng.GetStats("tun-1")
	if !stats.Listening || !stats.SideAConnected || !stats.SideBConnected {
		t.Fatalf("expected listening & both sides connected, got %+v", stats)
	}
	if !stats.HandshakeVerified || stats.HandshakeCount < 2 || stats.HandshakeRttMs <= 0 {
		t.Fatalf("expected verified handshake with RTT > 0, got %+v", stats)
	}
	if stats.SideAInitPackets == 0 || stats.SideBRespPackets == 0 || stats.SideADataPackets == 0 || stats.SideADroppedPackets < 2 {
		t.Fatalf("expected init/resp/data/dropped counters populated, got %+v", stats)
	}
	if stats.Diagnosis != DiagConnectedE2EE {
		t.Fatalf("expected diagnosis %s, got %s", DiagConnectedE2EE, stats.Diagnosis)
	}

	// 8. Verify live ProbeTunnel detects delta packets
	go func() {
		time.Sleep(80 * time.Millisecond)
		_, _ = peerARoamed.WriteToUDP(makeWGData(0x11223344, []byte("probe-ping-a")), relayAddrA)
		_, _ = peerB.WriteToUDP(makeWGData(0x778899AA, []byte("probe-pong-b")), relayAddrB)
	}()
	probe := eng.ProbeTunnel(context.Background(), "tun-1", true, time.Second)
	if probe.DeltaSideAPackets == 0 || probe.DeltaSideBPackets == 0 || probe.Stats.Diagnosis != DiagConnectedE2EE {
		t.Fatalf("expected probe to capture live packet deltas, got %+v", probe)
	}

	// 9. Stop tunnel and verify port is released cleanly
	eng.StopTunnel("tun-1")
	rebind, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: portA})
	if err != nil {
		t.Fatalf("expected portA %d to be released after StopTunnel, got err=%v", portA, err)
	}
	_ = rebind.Close()
}
