//go:build linux

package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"unsafe"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"golang.org/x/sys/unix"
)

type linuxPlatform struct{}

// Current returns the Linux / Docker / NAS / OpenWrt HAL implementation (pure Go, CGO_ENABLED=0).
func Current() Platform { return &linuxPlatform{} }

func (*linuxPlatform) Name() string          { return "linux" }
func (*linuxPlatform) SupportsGateway() bool { return true }

func htons(v uint16) uint16 { return (v << 8) | (v >> 8) }

func (*linuxPlatform) PreparePhysicalNIC(iface string, _ net.HardwareAddr) error {
	// On Linux, AF_PACKET allows independent source MAC spoofing without changing the host NIC's primary MAC!
	if _, err := net.InterfaceByName(iface); err != nil {
		return fmt.Errorf("interface %s not found: %w", iface, err)
	}
	_ = exec.Command("ip", "link", "set", "dev", iface, "up").Run()
	return nil
}

type linuxPacketTransport struct {
	fd      int
	ifIndex int
	buf     []byte
	mu      sync.Mutex
	closed  bool
}

func (*linuxPlatform) OpenTransport(iface string, _ FilterSpec) (PacketTransport, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("lookup interface %s: %w", iface, err)
	}
	proto := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, proto)
	if err != nil {
		return nil, fmt.Errorf("open AF_PACKET socket (need CAP_NET_RAW / root): %w", err)
	}
	sll := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  ifc.Index,
	}
	if err := unix.Bind(fd, sll); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("bind AF_PACKET to %s: %w", iface, err)
	}
	mreq := &unix.PacketMreq{
		Ifindex: int32(ifc.Index),
		Type:    unix.PACKET_MR_PROMISC,
	}
	_ = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, mreq)
	tv := unix.Timeval{Sec: 0, Usec: 100000}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	return &linuxPacketTransport{
		fd:      fd,
		ifIndex: ifc.Index,
		buf:     make([]byte, 4096),
	}, nil
}

func (t *linuxPacketTransport) ReadFrame(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, _, err := unix.Recvfrom(t.fd, t.buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				continue
			}
			return nil, err
		}
		if n < 14 {
			continue
		}
		return append([]byte(nil), t.buf[:n]...), nil
	}
}

func (t *linuxPacketTransport) WriteFrame(raw []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return os.ErrClosed
	}
	sll := &unix.SockaddrLinklayer{
		Ifindex: t.ifIndex,
		Halen:   6,
	}
	if len(raw) >= 6 {
		copy(sll.Addr[:6], raw[:6])
	}
	return unix.Sendto(t.fd, raw, 0, sll)
}

func (t *linuxPacketTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	return unix.Close(t.fd)
}

type linuxTapNIC struct {
	name    string
	fd      int
	stbMAC  net.HardwareAddr
	peerMAC net.HardwareAddr
	buf     []byte
	mu      sync.Mutex
	closed  bool
}

type ifReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

func (*linuxPlatform) CreateVirtualNIC(name string, stbMAC net.HardwareAddr) (VirtualNIC, error) {
	if name == "" {
		name = "iptv0"
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun (Docker needs --device=/dev/net/tun --cap-add=NET_ADMIN): %w", err)
	}
	var req ifReq
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF(%s): %w", name, errno)
	}
	actualName := strings.TrimRight(string(req.Name[:]), "\x00")
	// Synthetic peer MAC used as next-hop on TAP L2 link
	peerMAC := net.HardwareAddr{0x66, 0x65, 0x74, 0x68, 0x00, 0x01}

	if out, err := exec.Command("ip", "link", "set", "dev", actualName, "address", stbMAC.String(), "up").CombinedOutput(); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ip link set %s: %w (%s)", actualName, err, strings.TrimSpace(string(out)))
	}
	// Set non-blocking? Keep poll via unix.Poll in ReadIPv4 so ctx cancels cleanly
	return &linuxTapNIC{
		name:    actualName,
		fd:      fd,
		stbMAC:  append(net.HardwareAddr(nil), stbMAC...),
		peerMAC: peerMAC,
		buf:     make([]byte, 4096),
	}, nil
}

func (n *linuxTapNIC) Name() string              { return n.name }
func (n *linuxTapNIC) PeerMAC() net.HardwareAddr { return n.peerMAC }

func (n *linuxTapNIC) ReadIPv4(ctx context.Context) ([]byte, error) {
	pfd := []unix.PollFd{{Fd: int32(n.fd), Events: unix.POLLIN}}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cnt, err := unix.Poll(pfd, 100)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, err
		}
		if cnt == 0 {
			continue
		}
		nr, err := unix.Read(n.fd, n.buf)
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return nil, err
		}
		if nr < 34 || !bytes.Equal(n.buf[6:12], n.stbMAC) || binary.BigEndian.Uint16(n.buf[12:14]) != 0x0800 {
			continue
		}
		ipLen := int(binary.BigEndian.Uint16(n.buf[16:18]))
		if ipLen >= 20 && ipLen <= nr-14 && ipLen <= 1500 {
			return append([]byte(nil), n.buf[14:14+ipLen]...), nil
		}
	}
}

func (n *linuxTapNIC) WriteIPv4(ipPacket []byte, peerMAC net.HardwareAddr) error {
	if len(ipPacket) < 20 {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return os.ErrClosed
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
	_, err := unix.Write(n.fd, frame)
	return err
}

func (n *linuxTapNIC) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	return unix.Close(n.fd)
}

func (*linuxPlatform) ConfigureNetwork(nic VirtualNIC, spec RouteSpec) ([]string, error) {
	ip4 := spec.IP.To4()
	if ip4 == nil {
		return nil, errors.New("invalid IPv4 address")
	}
	ones, _ := spec.Mask.Size()
	if ones == 0 {
		ones = 24
	}
	cidr := fmt.Sprintf("%s/%d", ip4.String(), ones)
	tableStr := fmt.Sprintf("%d", spec.TableID)
	mtuStr := fmt.Sprintf("%d", spec.MTU)

	if out, err := exec.Command("ip", "link", "set", "dev", nic.Name(), "mtu", mtuStr, "up").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ip link mtu: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "addr", "replace", cidr, "dev", nic.Name()).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ip addr replace %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
	}

	// Synthetic gateway on TAP subnet with permanent ARP entry so Linux forwards unicast frames cleanly
	gw := net.IPv4(ip4[0], ip4[1], ip4[2], 1)
	if gw.Equal(ip4) {
		gw = net.IPv4(ip4[0], ip4[1], ip4[2], 254)
	}
	_ = exec.Command("ip", "neigh", "replace", gw.String(), "lladdr", nic.PeerMAC().String(), "nud", "permanent", "dev", nic.Name()).Run()

	// Policy routing table ensures default internet / VPN / Clash is NEVER polluted
	_ = exec.Command("ip", "route", "flush", "table", tableStr).Run()
	_ = exec.Command("ip", "route", "replace", "default", "via", gw.String(), "dev", nic.Name(), "mtu", mtuStr, "table", tableStr).Run()
	_ = exec.Command("ip", "rule", "del", "table", tableStr, "pref", "1000").Run()
	_ = exec.Command("ip", "rule", "add", "from", ip4.String()+"/32", "table", tableStr, "pref", "1000").Run()

	var applied []string
	applied = append(applied, fmt.Sprintf("policy table %s: from %s -> via %s dev %s (mtu %d)", tableStr, ip4, gw, nic.Name(), spec.MTU))

	for _, mcidr := range spec.MulticastRoutes {
		_ = exec.Command("ip", "route", "replace", mcidr, "dev", nic.Name()).Run()
		applied = append(applied, fmt.Sprintf("%s -> %s (multicast)", mcidr, nic.Name()))
	}
	for _, ucidr := range spec.UnicastRoutes {
		_ = exec.Command("ip", "route", "replace", ucidr, "via", gw.String(), "dev", nic.Name(), "mtu", mtuStr, "table", tableStr).Run()
		applied = append(applied, fmt.Sprintf("%s -> %s (table %s, mtu %d)", ucidr, gw, tableStr, spec.MTU))
	}
	return applied, nil
}

func (*linuxPlatform) CleanupNetwork(nicName string, spec RouteSpec) error {
	tableStr := fmt.Sprintf("%d", spec.TableID)
	_ = exec.Command("ip", "rule", "del", "table", tableStr, "pref", "1000").Run()
	_ = exec.Command("ip", "route", "flush", "table", tableStr).Run()
	for _, mcidr := range spec.MulticastRoutes {
		_ = exec.Command("ip", "route", "del", mcidr, "dev", nicName).Run()
	}
	return nil
}

// MulticastGroups parses /proc/net/igmp in pure Go (zero subprocesses).
func (*linuxPlatform) MulticastGroups(nicName string) ([]net.IP, error) {
	f, err := os.Open("/proc/net/igmp")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var groups []net.IP
	inTarget := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				inTarget = fields[1] == nicName
			}
			continue
		}
		if !inTarget {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || len(fields[0]) != 8 {
			continue
		}
		raw, err := hex.DecodeString(fields[0])
		if err != nil || len(raw) != 4 {
			continue
		}
		// /proc/net/igmp prints IPv4 in host byte order (little-endian on x86_64/arm64)
		groups = append(groups, net.IPv4(raw[3], raw[2], raw[1], raw[0]).To4())
	}
	return groups, nil
}

func (*linuxPlatform) DoctorChecks(cfg *config.Config, redact bool) []DoctorItem {
	var items []DoctorItem
	if _, err := os.Stat("/dev/net/tun"); err == nil {
		items = append(items, DoctorItem{Name: "tun_device", Status: "pass", Message: "/dev/net/tun available"})
	} else {
		items = append(items, DoctorItem{Name: "tun_device", Status: "fail", Message: "/dev/net/tun missing (add --device=/dev/net/tun in Docker)"})
	}
	phys, err := net.InterfaceByName(cfg.Interface.Physical)
	if err != nil {
		items = append(items, DoctorItem{Name: "physical_nic", Status: "fail", Message: fmt.Sprintf("%s not found", cfg.Interface.Physical)})
	} else {
		mac := phys.HardwareAddr.String()
		if redact && len(mac) == 17 {
			mac = mac[:8] + ":**:**:" + mac[15:]
		}
		items = append(items, DoctorItem{Name: "physical_nic", Status: "pass", Message: fmt.Sprintf("%s UP=%v MAC=%s", phys.Name, phys.Flags&net.FlagUp != 0, mac)})
	}
	virt, err := net.InterfaceByName(cfg.Interface.Virtual)
	if err != nil {
		items = append(items, DoctorItem{Name: "virtual_nic", Status: "warn", Message: fmt.Sprintf("%s not active yet", cfg.Interface.Virtual)})
	} else {
		addrs, _ := virt.Addrs()
		items = append(items, DoctorItem{Name: "virtual_nic", Status: "pass", Message: fmt.Sprintf("%s UP=%v addrs=%v", virt.Name, virt.Flags&net.FlagUp != 0, addrs)})
	}
	return items
}
