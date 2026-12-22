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

// WGHeader holds the unencrypted WireGuard wire framing header fields
// (Section 5.4 of the WireGuard whitepaper) parsed without any cryptographic keys.
type WGHeader struct {
	Type          WGPacketType
	SenderIndex   uint32 // Type 1 [4..7], Type 2 [4..7]
	ReceiverIndex uint32 // Type 2 [8..11], Type 3 [4..7], Type 4 [4..7]
	Counter       uint64 // Type 4 [8..15]
}

// ParseWireGuardHeader validates WireGuard wire framing (Section 5.4 of the
// WireGuard whitepaper) without holding or touching any cryptographic keys.
func ParseWireGuardHeader(buf []byte) (WGHeader, bool) {
	n := len(buf)
	if n < 32 || n > 65535 {
		return WGHeader{}, false
	}
	// Reserved bytes [1..3] are always zero in WireGuard.
	if buf[1] != 0 || buf[2] != 0 || buf[3] != 0 {
		return WGHeader{}, false
	}

	switch WGPacketType(buf[0]) {
	case WGHandshakeInit:
		if n != 148 {
			return WGHeader{}, false
		}
		return WGHeader{
			Type:        WGHandshakeInit,
			SenderIndex: binary.LittleEndian.Uint32(buf[4:8]),
		}, true

	case WGHandshakeResp:
		if n != 92 {
			return WGHeader{}, false
		}
		return WGHeader{
			Type:          WGHandshakeResp,
			SenderIndex:   binary.LittleEndian.Uint32(buf[4:8]),
			ReceiverIndex: binary.LittleEndian.Uint32(buf[8:12]),
		}, true

	case WGCookieReply:
		if n != 64 {
			return WGHeader{}, false
		}
		return WGHeader{
			Type:          WGCookieReply,
			ReceiverIndex: binary.LittleEndian.Uint32(buf[4:8]),
		}, true

	case WGTransportData:
		// Minimum 32 bytes (4 header + 4 receiver_index + 8 counter + 16 AEAD tag)
		return WGHeader{
			Type:          WGTransportData,
			ReceiverIndex: binary.LittleEndian.Uint32(buf[4:8]),
			Counter:       binary.LittleEndian.Uint64(buf[8:16]),
		}, true

	default:
		return WGHeader{}, false
	}
}

// InspectWireGuardPacket validates WireGuard wire framing (Section 5.4 of the
// WireGuard whitepaper) without holding or touching any cryptographic keys.
//
// Returns:
//   - pktType: WireGuard message type (1..4)
//   - idx: sender_index for Type 1; receiver_index for Types 2, 3, and 4
//   - ok: true if packet conforms strictly to WireGuard framing rules
func InspectWireGuardPacket(buf []byte) (pktType WGPacketType, idx uint32, ok bool) {
	hdr, valid := ParseWireGuardHeader(buf)
	if !valid {
		return 0, 0, false
	}
	if hdr.Type == WGHandshakeInit {
		return hdr.Type, hdr.SenderIndex, true
	}
	return hdr.Type, hdr.ReceiverIndex, true
}
