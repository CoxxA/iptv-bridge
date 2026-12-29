package extract

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ReadPCAPFrames parses Ethernet frames from standard libpcap (.pcap) or PCAPNG (.pcapng) streams.
// Pure Go implementation with zero cgo/libpcap dependency.
func ReadPCAPFrames(r io.Reader) ([][]byte, error) {
	all, err := io.ReadAll(io.LimitReader(r, 64<<20)) // 64 MiB cap
	if err != nil {
		return nil, err
	}
	if len(all) < 24 {
		return nil, fmt.Errorf("file too small to be pcap/pcapng (%d bytes)", len(all))
	}
	magic := binary.LittleEndian.Uint32(all[0:4])
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d: // libpcap little-endian (us / ns)
		return parseLibpcap(all, binary.LittleEndian)
	case 0xd4c3b2a1, 0x4d3cb2a1: // libpcap big-endian (us / ns)
		return parseLibpcap(all, binary.BigEndian)
	case 0x0a0d0d0a: // PCAPNG Section Header Block
		return parsePCAPNG(all)
	default:
		return nil, fmt.Errorf("unsupported capture format magic 0x%08x (expected .pcap or .pcapng)", magic)
	}
}

func parseLibpcap(b []byte, order binary.ByteOrder) ([][]byte, error) {
	var frames [][]byte
	for off := 24; off+16 <= len(b); {
		inclLen := int(order.Uint32(b[off+8 : off+12]))
		off += 16
		if inclLen < 0 || off+inclLen > len(b) {
			break
		}
		frame := append([]byte(nil), b[off:off+inclLen]...)
		frames = append(frames, frame)
		off += inclLen
	}
	return frames, nil
}

func parsePCAPNG(b []byte) ([][]byte, error) {
	var frames [][]byte
	var order binary.ByteOrder = binary.LittleEndian

	for off := 0; off+12 <= len(b); {
		btype := binary.LittleEndian.Uint32(b[off : off+4])
		if btype == 0x0a0d0d0a {
			if off+12 <= len(b) {
				bom := binary.LittleEndian.Uint32(b[off+8 : off+12])
				if bom == 0x4d3c2b1a {
					order = binary.BigEndian
				} else {
					order = binary.LittleEndian
				}
			}
		}
		bt := order.Uint32(b[off : off+4])
		blen := int(order.Uint32(b[off+4 : off+8]))
		if blen < 12 || off+blen > len(b) {
			break
		}
		switch bt {
		case 0x00000006: // Enhanced Packet Block (EPB)
			if blen >= 32 {
				capLen := int(order.Uint32(b[off+20 : off+24]))
				if capLen >= 0 && off+28+capLen <= off+blen-4 {
					frames = append(frames, append([]byte(nil), b[off+28:off+28+capLen]...))
				}
			}
		case 0x00000003: // Simple Packet Block (SPB)
			if blen >= 20 {
				origLen := int(order.Uint32(b[off+8 : off+12]))
				avail := blen - 16
				if origLen < avail {
					avail = origLen
				}
				if avail > 0 {
					frames = append(frames, append([]byte(nil), b[off+12:off+12+avail]...))
				}
			}
		}
		off += blen
	}
	return frames, nil
}
