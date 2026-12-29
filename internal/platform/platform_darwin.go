//go:build darwin

package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"golang.org/x/sys/unix"
)

const (
	biocSetF       = 0x80104267 // _IOW('B', 103, struct bpf_program)
	biocSHdrCmplt  = 0x80044275 // _IOW('B', 117, u_int)
	biocImmediate  = 0x80044270 // _IOW('B', 112, u_int)
	biocPromisc    = 0x20004269 // _IO('B', 105)
	biocGBLen      = 0x40044266 // _IOR('B', 102, u_int)
	biocSetIf      = 0x8020426c // _IOW('B', 108, struct ifreq)
	biocSRTimeout  = 0x8010426d // _IOW('B', 109, struct timeval)
	netRTIfList2   = 6          // NET_RT_IFLIST2 on Darwin
	rtmNewMAddr    = 0x0f       // RTM_NEWMADDR on Darwin (sizeof(ifma_msghdr) = 16)
	rtmNewMAddr2   = 0x13       // RTM_NEWMADDR2 on Darwin (sizeof(ifma_msghdr2) = 20)
	rtaIfa         = 0x20       // RTA_IFA (multicast group address in ifma_msghdr/ifma_msghdr2)
)

type darwinPlatform struct{}

// Current returns the macOS HAL implementation.
func Current() Platform { return &darwinPlatform{} }

func (*darwinPlatform) Name() string          { return "darwin" }
func (*darwinPlatform) SupportsGateway() bool { return true }

func (*darwinPlatform) PreparePhysicalNIC(iface string, hostMAC net.HardwareAddr) error {
	if len(hostMAC) != 6 {
		return nil
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("interface %s not found: %w", iface, err)
	}
	if !strings.EqualFold(ifc.HardwareAddr.String(), hostMAC.String()) {
		if out, err := exec.Command("/sbin/ifconfig", iface, "ether", hostMAC.String()).CombinedOutput(); err != nil {
			return fmt.Errorf("set %s ether %s: %w (%s)", iface, hostMAC, err, strings.TrimSpace(string(out)))
		}
	}
	for i := 0; i < 15; i++ {
		out, _ := exec.Command("/sbin/ifconfig", iface).Output()
		if strings.Contains(string(out), "status: active") {
			break
		}
		time.Sleep(time.Second)
	}
	return nil
}

type bpfTransport struct {
	fd     int
	buf    []byte
	queue  [][]byte
	mu     sync.Mutex
	closed bool
}

func openBPF(iface string, filter FilterSpec) (*bpfTransport, error) {
	var fd int = -1
	var lastErr error
	for i := 0; i < 256; i++ {
		p := fmt.Sprintf("/dev/bpf%d", i)
		f, err := unix.Open(p, unix.O_RDWR, 0)
		if err == nil {
			fd = f
			break
		}
		lastErr = err
		if !errors.Is(err, unix.EBUSY) {
			break
		}
	}
	if fd < 0 {
		return nil, fmt.Errorf("open /dev/bpf failed (need root/sudo): %w", lastErr)
	}

	cleanup := func(err error) (*bpfTransport, error) {
		_ = unix.Close(fd)
		return nil, err
	}

	// Bind BPF fd to target interface via BIOCSETIF
	var ifr [32]byte
	copy(ifr[:], iface)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocSetIf, uintptr(unsafe.Pointer(&ifr[0]))); errno != 0 {
		return cleanup(fmt.Errorf("BIOCSETIF(%s): %w", iface, errno))
	}

	// Enable immediate mode, promiscuous mode, and header-complete for TX
	one := uint32(1)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocImmediate, uintptr(unsafe.Pointer(&one))); errno != 0 {
		return cleanup(fmt.Errorf("BIOCIMMEDIATE(%s): %w", iface, errno))
	}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocPromisc, 0)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocSHdrCmplt, uintptr(unsafe.Pointer(&one)))

	// 100ms read timeout so context cancellation wakes cleanly
	tv := unix.Timeval{Sec: 0, Usec: 100000}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocSRTimeout, uintptr(unsafe.Pointer(&tv)))

	// Install compact kernel-level BPF filter to drop unrelated LAN/Internet traffic in kernel
	if insns := buildDarwinBPF(filter); len(insns) > 0 {
		prog := unix.BpfProgram{
			Len:   uint32(len(insns)),
			Insns: &insns[0],
		}
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocSetF, uintptr(unsafe.Pointer(&prog)))
	}

	var blen uint32 = 32768
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), biocGBLen, uintptr(unsafe.Pointer(&blen)))
	if blen < 4096 {
		blen = 32768
	}

	return &bpfTransport{
		fd:  fd,
		buf: make([]byte, blen),
	}, nil
}

// buildDarwinBPF generates kernel BPF bytecode filtering on ethertype (supports VLAN 0x8100).
func buildDarwinBPF(spec FilterSpec) []unix.BpfInsn {
	const (
		ldh = unix.BPF_LD | unix.BPF_H | unix.BPF_ABS
		jeq = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		ret = unix.BPF_RET | unix.BPF_K
	)
	switch spec.Mode {
	case "virtual":
		// Accept IPv4 (0x0800) only on feth1
		return []unix.BpfInsn{
			{Code: ldh, K: 12},
			{Code: jeq, Jt: 0, Jf: 1, K: 0x0800},
			{Code: ret, K: 0x00040000},
			{Code: ret, K: 0},
		}
	case "pppoe":
		if spec.VLANID == 0 {
			// Accept PPPoE Discovery (0x8863) or Session (0x8864) only — drops 99.9% of regular traffic in kernel
			return []unix.BpfInsn{
				{Code: ldh, K: 12},
				{Code: jeq, Jt: 1, Jf: 0, K: 0x8863},
				{Code: jeq, Jt: 0, Jf: 1, K: 0x8864},
				{Code: ret, K: 0x00040000},
				{Code: ret, K: 0},
			}
		}
		// Accept 802.1Q VLAN (0x8100) carrying PPPoE
		return []unix.BpfInsn{
			{Code: ldh, K: 12},
			{Code: jeq, Jt: 0, Jf: 3, K: 0x8100},
			{Code: ldh, K: 16},
			{Code: jeq, Jt: 1, Jf: 0, K: 0x8863},
			{Code: jeq, Jt: 0, Jf: 1, K: 0x8864},
			{Code: ret, K: 0x00040000},
			{Code: ret, K: 0},
		}
	case "extract":
		// Accept PPPoE (0x8863/0x8864), IPv4 (0x0800 for DHCP), or 802.1Q VLAN (0x8100)
		return []unix.BpfInsn{
			{Code: ldh, K: 12},
			{Code: jeq, Jt: 3, Jf: 0, K: 0x8863},
			{Code: jeq, Jt: 2, Jf: 0, K: 0x8864},
			{Code: jeq, Jt: 1, Jf: 0, K: 0x8100},
			{Code: jeq, Jt: 0, Jf: 1, K: 0x0800},
			{Code: ret, K: 0x00040000},
			{Code: ret, K: 0},
		}
	default:
		// ipoe / static: accept IPv4 (0x0800), ARP (0x0806), or VLAN (0x8100)
		return []unix.BpfInsn{
			{Code: ldh, K: 12},
			{Code: jeq, Jt: 2, Jf: 0, K: 0x0800},
			{Code: jeq, Jt: 1, Jf: 0, K: 0x0806},
			{Code: jeq, Jt: 0, Jf: 1, K: 0x8100},
			{Code: ret, K: 0x00040000},
			{Code: ret, K: 0},
		}
	}
}

func bpfWordAlign(x int) int {
	const align = 4
	return (x + (align - 1)) &^ (align - 1)
}

func (t *bpfTransport) ReadFrame(ctx context.Context) ([]byte, error) {
	for {
		if len(t.queue) > 0 {
			fr := t.queue[0]
			t.queue = t.queue[1:]
			return fr, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := unix.Read(t.fd, t.buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return nil, err
		}
		if n == 0 {
			continue
		}
		// Unpack Darwin bpf_hdr packets (timeval32 8B + caplen 4B + datalen 4B + hdrlen 2B = 18B)
		for off := 0; off+18 <= n; {
			capLen := int(binary.LittleEndian.Uint32(t.buf[off+8 : off+12]))
			hdrLen := int(binary.LittleEndian.Uint16(t.buf[off+16 : off+18]))
			if hdrLen < 18 || off+hdrLen+capLen > n {
				break
			}
			frame := append([]byte(nil), t.buf[off+hdrLen:off+hdrLen+capLen]...)
			t.queue = append(t.queue, frame)
			off += bpfWordAlign(hdrLen + capLen)
		}
	}
}

func (t *bpfTransport) WriteFrame(raw []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	_, err := unix.Write(t.fd, raw)
	return err
}

func (t *bpfTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	return unix.Close(t.fd)
}

func (*darwinPlatform) OpenTransport(iface string, filter FilterSpec) (PacketTransport, error) {
	return openBPF(iface, filter)
}

type darwinFethNIC struct {
	hostIf  string
	peerIf  string
	stbMAC  net.HardwareAddr
	peerMAC net.HardwareAddr
	bpf     *bpfTransport
}

func (*darwinPlatform) CreateVirtualNIC(name string, stbMAC net.HardwareAddr) (VirtualNIC, error) {
	hostIf := name
	if hostIf == "" || !strings.HasPrefix(hostIf, "feth") {
		hostIf = "feth0"
	}
	peerIf := "feth1"
	if hostIf == "feth1" {
		peerIf = "feth0"
	}
	_ = exec.Command("/sbin/ifconfig", hostIf, "destroy").Run()
	_ = exec.Command("/sbin/ifconfig", peerIf, "destroy").Run()
	for _, args := range [][]string{
		{hostIf, "create"},
		{peerIf, "create"},
		{hostIf, "peer", peerIf},
		{hostIf, "lladdr", stbMAC.String(), "up"},
		{peerIf, "up"},
	} {
		if out, err := exec.Command("/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("ifconfig %v failed: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}
	peerIface, err := net.InterfaceByName(peerIf)
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", peerIf, err)
	}
	bpf, err := openBPF(peerIf, FilterSpec{Mode: "virtual", STBMAC: stbMAC})
	if err != nil {
		return nil, err
	}
	return &darwinFethNIC{
		hostIf:  hostIf,
		peerIf:  peerIf,
		stbMAC:  append(net.HardwareAddr(nil), stbMAC...),
		peerMAC: append(net.HardwareAddr(nil), peerIface.HardwareAddr...),
		bpf:     bpf,
	}, nil
}

func (n *darwinFethNIC) Name() string              { return n.hostIf }
func (n *darwinFethNIC) PeerMAC() net.HardwareAddr { return n.peerMAC }

func (n *darwinFethNIC) ReadIPv4(ctx context.Context) ([]byte, error) {
	for {
		fr, err := n.bpf.ReadFrame(ctx)
		if err != nil {
			return nil, err
		}
		if len(fr) < 34 {
			continue
		}
		if !bytes.Equal(fr[6:12], n.stbMAC) {
			continue
		}
		if binary.BigEndian.Uint16(fr[12:14]) != 0x0800 {
			continue
		}
		ipLen := int(binary.BigEndian.Uint16(fr[16:18]))
		if ipLen >= 20 && ipLen <= len(fr)-14 && ipLen <= 1500 {
			return fr[14 : 14+ipLen], nil
		}
	}
}

func (n *darwinFethNIC) WriteIPv4(ipPacket []byte, peerMAC net.HardwareAddr) error {
	if len(ipPacket) < 20 {
		return nil
	}
	frame := make([]byte, 14+len(ipPacket))
	if ipPacket[16]&0xf0 == 0xe0 {
		frame[0], frame[1], frame[2] = 0x01, 0x00, 0x5e
		frame[3] = ipPacket[17] & 0x7f
		frame[4] = ipPacket[18]
		frame[5] = ipPacket[19]
	} else {
		copy(frame[0:6], n.stbMAC)
	}
	src := peerMAC
	if len(src) != 6 {
		src = n.peerMAC
	}
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	copy(frame[14:], ipPacket)
	return n.bpf.WriteFrame(frame)
}

func (n *darwinFethNIC) Close() error {
	err := n.bpf.Close()
	_ = exec.Command("/sbin/ifconfig", n.hostIf, "destroy").Run()
	_ = exec.Command("/sbin/ifconfig", n.peerIf, "destroy").Run()
	return err
}

func (*darwinPlatform) ConfigureNetwork(nic VirtualNIC, spec RouteSpec) ([]string, error) {
	ip4 := spec.IP.To4()
	if ip4 == nil {
		return nil, errors.New("invalid IPv4 address")
	}
	mask := spec.Mask
	if len(mask) != 4 {
		mask = net.CIDRMask(24, 32)
	}
	maskStr := fmt.Sprintf("%d.%d.%d.%d", mask[0], mask[1], mask[2], mask[3])
	if out, err := exec.Command("/sbin/ifconfig", nic.Name(), "inet", ip4.String(), "netmask", maskStr, "up").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ifconfig %s inet %s: %w (%s)", nic.Name(), ip4, err, strings.TrimSpace(string(out)))
	}

	var applied []string
	for _, mcidr := range spec.MulticastRoutes {
		_ = exec.Command("/sbin/route", "-n", "delete", "-net", mcidr).Run()
		if out, err := exec.Command("/sbin/route", "-n", "add", "-net", mcidr, "-interface", nic.Name()).CombinedOutput(); err != nil {
			return applied, fmt.Errorf("add multicast route %s: %w (%s)", mcidr, err, strings.TrimSpace(string(out)))
		}
		applied = append(applied, fmt.Sprintf("%s -> %s (multicast)", mcidr, nic.Name()))
	}

	// Synthetic gateway on feth0/24 bound to feth1 permanent ARP for zero-pollution -ifscope unicast routing
	gw := net.IPv4(ip4[0], ip4[1], ip4[2], 1)
	if gw.Equal(ip4) {
		gw = net.IPv4(ip4[0], ip4[1], ip4[2], 254)
	}
	if len(nic.PeerMAC()) == 6 {
		_ = exec.Command("/usr/sbin/arp", "-d", gw.String(), "ifscope", nic.Name()).Run()
		if out, err := exec.Command("/usr/sbin/arp", "-s", gw.String(), nic.PeerMAC().String(), "ifscope", nic.Name()).CombinedOutput(); err != nil {
			return applied, fmt.Errorf("set static arp %s: %w (%s)", gw, err, strings.TrimSpace(string(out)))
		}
	}

	mtuStr := fmt.Sprintf("%d", spec.MTU)
	for _, ucidr := range spec.UnicastRoutes {
		// Delete stale ifscope route if gateway changed across redials
		if existing, err := exec.Command("/sbin/route", "-n", "get", "-net", "-ifscope", nic.Name(), ucidr).CombinedOutput(); err == nil {
			for _, line := range strings.Split(string(existing), "\n") {
				if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "gateway:" && fields[1] != gw.String() {
					_ = exec.Command("/sbin/route", "-n", "delete", "-net", "-ifscope", nic.Name(), ucidr, fields[1]).Run()
				}
			}
		}
		_ = exec.Command("/sbin/route", "-n", "delete", "-net", "-ifscope", nic.Name(), ucidr, gw.String()).Run()
		if out, err := exec.Command("/sbin/route", "-n", "add", "-net", "-ifscope", nic.Name(), ucidr, gw.String(), "-mtu", mtuStr).CombinedOutput(); err != nil {
			return applied, fmt.Errorf("add unicast route %s: %w (%s)", ucidr, err, strings.TrimSpace(string(out)))
		}
		applied = append(applied, fmt.Sprintf("%s -> %s (%s, mtu %d)", ucidr, gw, nic.Name(), spec.MTU))
	}
	return applied, nil
}

func (*darwinPlatform) CleanupNetwork(nicName string, spec RouteSpec) error {
	for _, mcidr := range spec.MulticastRoutes {
		_ = exec.Command("/sbin/route", "-n", "delete", "-net", mcidr).Run()
	}
	if ip4 := spec.IP.To4(); ip4 != nil {
		gw := net.IPv4(ip4[0], ip4[1], ip4[2], 1)
		if gw.Equal(ip4) {
			gw = net.IPv4(ip4[0], ip4[1], ip4[2], 254)
		}
		for _, ucidr := range spec.UnicastRoutes {
			_ = exec.Command("/sbin/route", "-n", "delete", "-net", "-ifscope", nicName, ucidr, gw.String()).Run()
		}
		_ = exec.Command("/usr/sbin/arp", "-d", gw.String(), "ifscope", nicName).Run()
	}
	return nil
}

// MulticastGroups queries macOS kernel multicast table in-process via sysctl NET_RT_IFLIST2 (zero subprocesses).
func (*darwinPlatform) MulticastGroups(nicName string) ([]net.IP, error) {
	ifc, err := net.InterfaceByName(nicName)
	if err != nil {
		return nil, err
	}
	mib := [6]int32{unix.CTL_NET, unix.AF_ROUTE, 0, 0, netRTIfList2, int32(ifc.Index)}
	var n uintptr
	if _, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), 6, 0, uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 {
		return nil, errno
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if _, _, errno := syscall.Syscall6(syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), 6, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 {
		return nil, errno
	}
	buf = buf[:n]

	var groups []net.IP
	for off := 0; off+4 <= len(buf); {
		msglen := int(binary.LittleEndian.Uint16(buf[off : off+2]))
		if msglen < 4 || off+msglen > len(buf) {
			break
		}
		msgType := buf[off+3]
		hdrLen := 0
		if msgType == rtmNewMAddr2 && msglen >= 20 {
			hdrLen = 20 // sizeof(struct ifma_msghdr2) on Darwin
		} else if msgType == rtmNewMAddr && msglen >= 16 {
			hdrLen = 16 // sizeof(struct ifma_msghdr) on Darwin
		}
		if hdrLen > 0 {
			addrs := binary.LittleEndian.Uint32(buf[off+4 : off+8])
			idx := int(binary.LittleEndian.Uint16(buf[off+12 : off+14]))
			if idx == ifc.Index {
				saOff := off + hdrLen
				for bit := uint32(1); bit != 0 && saOff < off+msglen; bit <<= 1 {
					if addrs&bit == 0 {
						continue
					}
					if saOff+2 > off+msglen {
						break
					}
					saLen := int(buf[saOff])
					saFam := buf[saOff+1]
					if bit == rtaIfa && saFam == unix.AF_INET && saOff+8 <= off+msglen {
						ip := net.IPv4(buf[saOff+4], buf[saOff+5], buf[saOff+6], buf[saOff+7]).To4()
						groups = append(groups, ip)
					}
					step := saLen
					if step == 0 {
						step = 4
					} else if step%4 != 0 {
						step += 4 - (step % 4)
					}
					saOff += step
				}
			}
		}
		off += msglen
	}
	return groups, nil
}

func (*darwinPlatform) DoctorChecks(cfg *config.Config, redact bool) []DoctorItem {
	var items []DoctorItem
	phys, err := net.InterfaceByName(cfg.Interface.Physical)
	if err != nil {
		items = append(items, DoctorItem{Name: "physical_nic", Status: "fail", Message: fmt.Sprintf("%s not found: %v", cfg.Interface.Physical, err)})
	} else {
		mac := phys.HardwareAddr.String()
		if redact && len(mac) == 17 {
			mac = mac[:8] + ":**:**:" + mac[15:]
		}
		st := "pass"
		if phys.Flags&net.FlagUp == 0 {
			st = "fail"
		}
		items = append(items, DoctorItem{Name: "physical_nic", Status: st, Message: fmt.Sprintf("%s UP=%v MAC=%s", phys.Name, phys.Flags&net.FlagUp != 0, mac)})
	}
	virt, err := net.InterfaceByName(cfg.Interface.Virtual)
	if err != nil {
		items = append(items, DoctorItem{Name: "virtual_nic", Status: "warn", Message: fmt.Sprintf("%s not active yet", cfg.Interface.Virtual)})
	} else {
		addrs, _ := virt.Addrs()
		items = append(items, DoctorItem{Name: "virtual_nic", Status: "pass", Message: fmt.Sprintf("%s UP=%v addrs=%v", virt.Name, virt.Flags&net.FlagUp != 0, addrs)})
	}
	if out, err := exec.Command("/sbin/route", "-n", "get", "-net", "239.0.0.0/8").Output(); err == nil && strings.Contains(string(out), cfg.Interface.Virtual) {
		items = append(items, DoctorItem{Name: "multicast_route", Status: "pass", Message: "239.0.0.0/8 -> " + cfg.Interface.Virtual})
	} else {
		items = append(items, DoctorItem{Name: "multicast_route", Status: "warn", Message: "239.0.0.0/8 not routed via " + cfg.Interface.Virtual})
	}
	return items
}
