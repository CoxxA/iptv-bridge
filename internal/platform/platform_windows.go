//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"github.com/CoxxA/iptv-bridge/internal/config"
)

type windowsPlatform struct{}

// Current returns the Windows HAL implementation (zero-cgo Npcap extractor + offline PCAP support).
func Current() Platform { return &windowsPlatform{} }

func (*windowsPlatform) Name() string          { return "windows" }
func (*windowsPlatform) SupportsGateway() bool { return false }

func (*windowsPlatform) PreparePhysicalNIC(_ string, _ net.HardwareAddr) error { return nil }

func (*windowsPlatform) OpenTransport(iface string, _ FilterSpec) (PacketTransport, error) {
	dll := syscall.NewLazyDLL("wpcap.dll")
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("未检测到 Npcap (wpcap.dll)，请先安装 https://npcap.com 或使用 --pcap 离线解析抓包文件: %w", err)
	}
	openLive := dll.NewProc("pcap_open_live")
	nextEx := dll.NewProc("pcap_next_ex")
	sendPkt := dll.NewProc("pcap_sendpacket")
	closeProc := dll.NewProc("pcap_close")

	devBytes, err := syscall.BytePtrFromString(iface)
	if err != nil {
		return nil, err
	}
	errBuf := make([]byte, 256)
	handle, _, _ := openLive.Call(
		uintptr(unsafe.Pointer(devBytes)),
		uintptr(2048),
		uintptr(1),
		uintptr(100),
		uintptr(unsafe.Pointer(&errBuf[0])),
	)
	if handle == 0 {
		return nil, fmt.Errorf("pcap_open_live(%s) failed: %s", iface, string(errBuf))
	}
	return &winPcapTransport{
		handle:    handle,
		nextEx:    nextEx,
		sendPkt:   sendPkt,
		closeProc: closeProc,
	}, nil
}

type winPcapTransport struct {
	handle    uintptr
	nextEx    *syscall.LazyProc
	sendPkt   *syscall.LazyProc
	closeProc *syscall.LazyProc
}

type pcapPktHdr struct {
	TSec   uint32
	TUsec  uint32
	Caplen uint32
	Len    uint32
}

func (t *winPcapTransport) ReadFrame(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var hdr *pcapPktHdr
		var data *byte
		rc, _, _ := t.nextEx.Call(t.handle, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(rc) {
		case 1:
			if hdr != nil && data != nil && hdr.Caplen > 0 && hdr.Caplen <= 65535 {
				slice := unsafe.Slice(data, hdr.Caplen)
				return append([]byte(nil), slice...), nil
			}
		case 0:
			continue
		default:
			return nil, errors.New("pcap_next_ex returned error/EOF")
		}
	}
}

func (t *winPcapTransport) WriteFrame(raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	rc, _, _ := t.sendPkt.Call(t.handle, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)))
	if int32(rc) != 0 {
		return errors.New("pcap_sendpacket failed")
	}
	return nil
}

func (t *winPcapTransport) Close() error {
	if t.handle != 0 {
		_, _, _ = t.closeProc.Call(t.handle)
		t.handle = 0
	}
	return nil
}

func (*windowsPlatform) CreateVirtualNIC(_ string, _ net.HardwareAddr) (VirtualNIC, error) {
	return nil, errors.New("Windows 当前版本专注提供免安装单网口机顶盒克隆器 (extract / --pcap)；24 小时网关模式请部署在 Linux / Docker / NAS / macOS")
}

func (*windowsPlatform) ConfigureNetwork(_ VirtualNIC, _ RouteSpec) ([]string, error) {
	return nil, errors.New("unsupported on Windows")
}

func (*windowsPlatform) CleanupNetwork(_ string, _ RouteSpec) error { return nil }
func (*windowsPlatform) MulticastGroups(_ string) ([]net.IP, error) { return nil, nil }

func (*windowsPlatform) DoctorChecks(_ *config.Config, _ bool) []DoctorItem {
	dll := syscall.NewLazyDLL("wpcap.dll")
	if err := dll.Load(); err != nil {
		return []DoctorItem{{Name: "npcap", Status: "warn", Message: "未检测到 Npcap，仅可使用 --pcap 离线解析"}}
	}
	return []DoctorItem{{Name: "npcap", Status: "pass", Message: "Npcap (wpcap.dll) 可用，支持单网口直连机顶盒克隆"}}
}
