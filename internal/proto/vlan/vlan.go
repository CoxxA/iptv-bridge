package vlan

import (
	"encoding/binary"
	"net"
)

const (
	EtherTypeIPv4  uint16 = 0x0800
	EtherTypeARP   uint16 = 0x0806
	EtherTypeVLAN  uint16 = 0x8100
	EtherTypePPPoED uint16 = 0x8863
	EtherTypePPPoES uint16 = 0x8864
)

// Frame represents a decoded Ethernet frame with optional 802.1Q VLAN tag.
type Frame struct {
	Dst       net.HardwareAddr
	Src       net.HardwareAddr
	VLANID    uint16
	EtherType uint16
	Payload   []byte
}

// Wrap builds an Ethernet frame (with optional 802.1Q VLAN header when vlanID > 0), padded to >= 60 bytes.
func Wrap(dst, src net.HardwareAddr, vlanID uint16, etherType uint16, payload []byte) []byte {
	hdrLen := 14
	if vlanID > 0 {
		hdrLen = 18
	}
	total := hdrLen + len(payload)
	if total < 60 {
		total = 60
	}
	buf := make([]byte, total)
	copy(buf[0:6], dst)
	copy(buf[6:12], src)
	if vlanID > 0 {
		binary.BigEndian.PutUint16(buf[12:14], EtherTypeVLAN)
		binary.BigEndian.PutUint16(buf[14:16], vlanID&0x0fff)
		binary.BigEndian.PutUint16(buf[16:18], etherType)
	} else {
		binary.BigEndian.PutUint16(buf[12:14], etherType)
	}
	copy(buf[hdrLen:], payload)
	return buf
}

// Unwrap decodes an Ethernet frame and strips a single 802.1Q VLAN header if present.
func Unwrap(raw []byte) (Frame, bool) {
	if len(raw) < 14 {
		return Frame{}, false
	}
	f := Frame{
		Dst:       net.HardwareAddr(raw[0:6]),
		Src:       net.HardwareAddr(raw[6:12]),
		EtherType: binary.BigEndian.Uint16(raw[12:14]),
	}
	offset := 14
	if f.EtherType == EtherTypeVLAN {
		if len(raw) < 18 {
			return Frame{}, false
		}
		f.VLANID = binary.BigEndian.Uint16(raw[14:16]) & 0x0fff
		f.EtherType = binary.BigEndian.Uint16(raw[16:18])
		offset = 18
	}
	f.Payload = raw[offset:]
	return f, true
}
