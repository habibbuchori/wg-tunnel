package relay

import "encoding/binary"

// WGPacketType represents the 1-byte unencrypted WireGuard framing type.
type WGPacketType uint8

const (
	WGHandshakeInit WGPacketType = 1 // Exact size: 148 bytes
	WGHandshakeResp WGPacketType = 2 // Exact size: 92 bytes
	WGCookieReply   WGPacketType = 3 // Exact size: 64 bytes
	WGTransportData WGPacketType = 4 // Minimum size: 32 bytes
)

// InspectWireGuardPacket validates WireGuard wire framing (Section 5.4 of the
// WireGuard whitepaper) without holding or touching any cryptographic keys.
//
// Returns:
//   - pktType: WireGuard message type (1..4)
//   - idx: sender_index for Type 1; receiver_index for Types 2, 3, and 4
//   - ok: true if packet conforms strictly to WireGuard framing rules
func InspectWireGuardPacket(buf []byte) (pktType WGPacketType, idx uint32, ok bool) {
	n := len(buf)
	if n < 32 || n > 65535 {
		return 0, 0, false
	}
	// Reserved bytes [1..3] are always zero in WireGuard.
	if buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
		return 0, 0, false
	}

	switch WGPacketType(buf[0]) {
	case WGHandshakeInit:
		if n != 148 {
			return 0, 0, false
		}
		// sender_index at bytes [4..7]
		return WGHandshakeInit, binary.LittleEndian.Uint32(buf[4:8]), true

	case WGHandshakeResp:
		if n != 92 {
			return 0, 0, false
		}
		// sender_index at [4..7], receiver_index at [8..11]
		return WGHandshakeResp, binary.LittleEndian.Uint32(buf[8:12]), true

	case WGCookieReply:
		if n != 64 {
			return 0, 0, false
		}
		// receiver_index at [4..7]
		return WGCookieReply, binary.LittleEndian.Uint32(buf[4:8]), true

	case WGTransportData:
		// Minimum 32 bytes (4 header + 4 receiver_index + 8 counter + 16 AEAD tag)
		// receiver_index at [4..7]
		return WGTransportData, binary.LittleEndian.Uint32(buf[4:8]), true

	default:
		return 0, 0, false
	}
}
