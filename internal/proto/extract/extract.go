package extract

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"unicode"

	"github.com/CoxxA/iptv-bridge/internal/config"
	"github.com/CoxxA/iptv-bridge/internal/proto/ipoe"
	"github.com/CoxxA/iptv-bridge/internal/proto/vlan"
)

const spoofSessionID uint16 = 0x1234

// Result captures all cloned network identity attributes discovered from a physical STB.
type Result struct {
	Mode          string            `json:"mode"` // pppoe | ipoe
	VLANID        uint16            `json:"vlan_id"`
	STBMAC        string            `json:"stb_mac"`
	HostMAC       string            `json:"host_mac"`
	Username      string            `json:"username,omitempty"`
	Password      string            `json:"password,omitempty"`
	Option60Raw   string            `json:"option60_raw,omitempty"`
	Option60ASCII string            `json:"option60_ascii,omitempty"`
	Hostname      string            `json:"hostname,omitempty"`
	ClientID      string            `json:"client_id,omitempty"`
	ParamReqList  string            `json:"param_req_list,omitempty"`
	ExtraOptions  map[uint8]string  `json:"extra_options,omitempty"`
	DHCPRoutes    []string          `json:"dhcp_routes,omitempty"`
	Notes         []string          `json:"notes,omitempty"`
}

// ToConfig converts a cloned STB profile into a ready-to-save Config layered over base.
func (r *Result) ToConfig(base *config.Config, physicalIF string) *config.Config {
	cfg := *base
	if physicalIF != "" {
		cfg.Interface.Physical = physicalIF
	}
	cfg.Interface.STBMAC = r.STBMAC
	cfg.Interface.HostMAC = r.HostMAC
	cfg.Interface.VLANID = r.VLANID
	cfg.Auth.Mode = r.Mode
	if r.Mode == "pppoe" {
		cfg.Auth.PPPoE.Username = r.Username
		cfg.Auth.PPPoE.Password = r.Password
	} else if r.Mode == "ipoe" {
		cfg.Auth.IPoE.Option60Encoder = "raw"
		if r.Option60Raw != "" {
			cfg.Auth.IPoE.Option60Value = r.Option60Raw
		}
		cfg.Auth.IPoE.Hostname = r.Hostname
		cfg.Auth.IPoE.ClientID = r.ClientID
		cfg.Auth.IPoE.ParamReqList = r.ParamReqList
		if len(r.ExtraOptions) > 0 {
			cfg.Auth.IPoE.ExtraOptions = make(map[uint8]string, len(r.ExtraOptions))
			for k, v := range r.ExtraOptions {
				cfg.Auth.IPoE.ExtraOptions[k] = v
			}
		}
	}
	if len(r.DHCPRoutes) > 0 {
		cfg.Routing.UnicastRoutes = append([]string(nil), r.DHCPRoutes...)
	}
	cfg.ApplyDefaults()
	return &cfg
}

// SuggestHostMAC shifts the last byte of stbMAC by 1 so OS kernel PPPoE.kext ignores STB frames.
func SuggestHostMAC(stb net.HardwareAddr) string {
	h := append(net.HardwareAddr(nil), stb...)
	if len(h) == 6 {
		h[5] = byte((int(h[5]) + 1) & 0xff)
	}
	return h.String()
}

// Cloner inspects Ethernet frames (live or offline PCAP) to clone PPPoE or IPoE STB credentials.
type Cloner struct {
	myMAC   net.HardwareAddr
	sendRaw func(rawFrame []byte) error
	onLog   func(msg string)
	result  *Result
	routes  map[string]struct{}
}

func NewCloner(myMAC net.HardwareAddr, sendRaw func([]byte) error, onLog func(string)) *Cloner {
	return &Cloner{
		myMAC:   append(net.HardwareAddr(nil), myMAC...),
		sendRaw: sendRaw,
		onLog:   onLog,
		routes:  make(map[string]struct{}),
	}
}

func (c *Cloner) logf(format string, args ...any) {
	if c.onLog != nil {
		c.onLog(fmt.Sprintf(format, args...))
	}
}

// Result returns the extracted STB identity if complete, or nil if still waiting.
func (c *Cloner) Result() *Result { return c.result }

func parsePPPoETags(data []byte) [][2][]byte {
	var out [][2][]byte
	for i := 0; i+4 <= len(data); {
		t := data[i : i+2]
		l := int(binary.BigEndian.Uint16(data[i+2 : i+4]))
		if i+4+l > len(data) {
			break
		}
		out = append(out, [2][]byte{t, data[i+4 : i+4+l]})
		i += 4 + l
	}
	return out
}

func buildPPPoETags(tags [][2][]byte) []byte {
	var buf []byte
	for _, tv := range tags {
		buf = append(buf, tv[0][0], tv[0][1], byte(len(tv[1])>>8), byte(len(tv[1])))
		buf = append(buf, tv[1]...)
	}
	return buf
}

func formatPrintableASCII(b []byte) string {
	for _, ch := range b {
		if ch < 0x20 || ch > 0x7e || !unicode.IsPrint(rune(ch)) {
			return ""
		}
	}
	return string(b)
}

func (c *Cloner) emitEth(dst net.HardwareAddr, vlanID uint16, ethType uint16, payload []byte) {
	if c.sendRaw == nil || len(c.myMAC) != 6 {
		return
	}
	_ = c.sendRaw(vlan.Wrap(dst, c.myMAC, vlanID, ethType, payload))
}

// ProcessFrame feeds one raw Ethernet frame into the cloner. Returns true when a complete STB profile is ready.
func (c *Cloner) ProcessFrame(raw []byte) bool {
	f, ok := vlan.Unwrap(raw)
	if !ok {
		return false
	}
	if len(c.myMAC) == 6 && bytes.Equal(f.Src, c.myMAC) {
		return false
	}

	switch f.EtherType {
	case vlan.EtherTypePPPoED:
		c.handlePPPoED(f)
	case vlan.EtherTypePPPoES:
		c.handlePPPoES(f)
	case vlan.EtherTypeIPv4:
		c.handleIPv4(f)
	}
	return c.result != nil
}

func (c *Cloner) handlePPPoED(f vlan.Frame) {
	if len(f.Payload) < 6 {
		return
	}
	code := f.Payload[1]
	plen := int(binary.BigEndian.Uint16(f.Payload[4:6]))
	if 6+plen > len(f.Payload) {
		plen = len(f.Payload) - 6
	}
	inTags := parsePPPoETags(f.Payload[6 : 6+plen])
	var replyTags [][2][]byte
	hasService := false
	for _, tv := range inTags {
		t := binary.BigEndian.Uint16(tv[0])
		if t == 0x0101 {
			hasService = true
			replyTags = append(replyTags, tv)
		} else if t == 0x0103 || t == 0x0110 {
			replyTags = append(replyTags, tv)
		}
	}
	if !hasService {
		replyTags = append([][2][]byte{{[]byte{0x01, 0x01}, nil}}, replyTags...)
	}
	replyTags = append(replyTags, [2][]byte{[]byte{0x01, 0x02}, []byte("IPTV-BRIDGE-BRAS")})
	tagBytes := buildPPPoETags(replyTags)

	switch code {
	case 0x09: // PADI -> spoof PADO
		pado := make([]byte, 6+len(tagBytes))
		pado[0], pado[1] = 0x11, 0x07
		binary.BigEndian.PutUint16(pado[4:6], uint16(len(tagBytes)))
		copy(pado[6:], tagBytes)
		c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoED, pado)
		c.logf("[1/3] 检测到 PPPoE 机顶盒 (%s, VLAN=%d) PADI，已回复伪装 PADO...", f.Src, f.VLANID)
	case 0x19: // PADR -> spoof PADS + LCP PAP Req
		pads := make([]byte, 6+len(tagBytes))
		pads[0], pads[1] = 0x11, 0x65
		binary.BigEndian.PutUint16(pads[2:4], spoofSessionID)
		binary.BigEndian.PutUint16(pads[4:6], uint16(len(tagBytes)))
		copy(pads[6:], tagBytes)
		c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoED, pads)

		lcpReq := []byte{0x01, 0x01, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23}
		pppoeLCP := make([]byte, 8+len(lcpReq))
		pppoeLCP[0], pppoeLCP[1] = 0x11, 0x00
		binary.BigEndian.PutUint16(pppoeLCP[2:4], spoofSessionID)
		binary.BigEndian.PutUint16(pppoeLCP[4:6], uint16(len(lcpReq)+2))
		binary.BigEndian.PutUint16(pppoeLCP[6:8], 0xc021)
		copy(pppoeLCP[8:], lcpReq)
		c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoES, pppoeLCP)
		c.logf("[2/3] 机顶盒 (%s) 已发 PADR，正在诱导 PAP 明文认证...", f.Src)
	}
}

func (c *Cloner) handlePPPoES(f vlan.Frame) {
	if len(f.Payload) < 8 {
		return
	}
	sid := binary.BigEndian.Uint16(f.Payload[2:4])
	pppProto := binary.BigEndian.Uint16(f.Payload[6:8])
	pppData := f.Payload[8:]

	// In live spoofing mode, clear mismatched sessions; in offline PCAP mode, accept any session containing PAP!
	if c.sendRaw != nil && sid != spoofSessionID {
		padt := []byte{0x11, 0xa7, byte(sid >> 8), byte(sid), 0, 0}
		c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoED, padt)
		return
	}

	if pppProto == 0xc021 && len(pppData) >= 4 && pppData[0] == 1 && c.sendRaw != nil {
		lcpLen := int(binary.BigEndian.Uint16(pppData[2:4]))
		if lcpLen <= len(pppData) && lcpLen >= 4 {
			ack := append([]byte(nil), pppData[:lcpLen]...)
			ack[0] = 2
			pkt := make([]byte, 8+len(ack))
			pkt[0], pkt[1] = 0x11, 0x00
			binary.BigEndian.PutUint16(pkt[2:4], spoofSessionID)
			binary.BigEndian.PutUint16(pkt[4:6], uint16(len(ack)+2))
			binary.BigEndian.PutUint16(pkt[6:8], 0xc021)
			copy(pkt[8:], ack)
			c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoES, pkt)

			lcpReq := []byte{0x01, 0x02, 0x00, 0x08, 0x03, 0x04, 0xc0, 0x23}
			reqPkt := make([]byte, 8+len(lcpReq))
			reqPkt[0], reqPkt[1] = 0x11, 0x00
			binary.BigEndian.PutUint16(reqPkt[2:4], spoofSessionID)
			binary.BigEndian.PutUint16(reqPkt[4:6], uint16(len(lcpReq)+2))
			binary.BigEndian.PutUint16(reqPkt[6:8], 0xc021)
			copy(reqPkt[8:], lcpReq)
			c.emitEth(f.Src, f.VLANID, vlan.EtherTypePPPoES, reqPkt)
		}
		return
	}

	if pppProto == 0xc023 && len(pppData) >= 6 && pppData[0] == 1 {
		ulen := int(pppData[4])
		if 6+ulen > len(pppData) {
			return
		}
		user := string(pppData[5 : 5+ulen])
		plen := int(pppData[5+ulen])
		if 6+ulen+plen > len(pppData) {
			return
		}
		pass := string(pppData[6+ulen : 6+ulen+plen])
		c.result = &Result{
			Mode:     "pppoe",
			VLANID:   f.VLANID,
			STBMAC:   f.Src.String(),
			HostMAC:  SuggestHostMAC(f.Src),
			Username: user,
			Password: pass,
			Notes:    []string{"PPPoE PAP credentials extracted successfully"},
		}
		c.logf("[3/3] 成功克隆 PPPoE 机顶盒身份 (MAC=%s, VLAN=%d, User=%s)", f.Src, f.VLANID, user)
	}
}

func (c *Cloner) handleIPv4(f vlan.Frame) {
	p := f.Payload
	if len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 {
		return
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl+8 {
		return
	}
	sport := binary.BigEndian.Uint16(p[ihl : ihl+2])
	dport := binary.BigEndian.Uint16(p[ihl+2 : ihl+4])

	// Capture ISP DHCP ACK Option 121/249 routes when analyzing offline PCAP captures
	if sport == 67 && dport == 68 {
		if msg, ok := ipoe.ParseDHCP(p[ihl+8:]); ok && msg.MsgType == 5 {
			for _, optCode := range []uint8{121, 249} {
				if raw, exists := msg.Options[optCode]; exists {
					for _, rt := range ipoe.ParseClasslessRoutes(raw) {
						c.routes[rt.Destination.String()] = struct{}{}
					}
				}
			}
			if c.result != nil && c.result.Mode == "ipoe" {
				c.syncRoutes()
			}
		}
		return
	}

	// Capture STB DHCP Discover / Request (UDP 68 -> 67)
	if sport != 68 || dport != 67 {
		return
	}
	msg, ok := ipoe.ParseDHCP(p[ihl+8:])
	if !ok || (msg.MsgType != 1 && msg.MsgType != 3) {
		return
	}
	stbMAC := f.Src
	if len(msg.ChAddr) == 6 && !bytes.Equal(msg.ChAddr, make([]byte, 6)) {
		stbMAC = msg.ChAddr
	}
	res := &Result{
		Mode:         "ipoe",
		VLANID:       f.VLANID,
		STBMAC:       stbMAC.String(),
		HostMAC:      SuggestHostMAC(stbMAC),
		ExtraOptions: make(map[uint8]string),
	}
	if v60, ok := msg.Options[60]; ok && len(v60) > 0 {
		res.Option60Raw = "hex:" + hex.EncodeToString(v60)
		res.Option60ASCII = formatPrintableASCII(v60)
		if res.Option60ASCII != "" {
			res.Notes = append(res.Notes, "Option 60 is printable ASCII")
		} else {
			res.Notes = append(res.Notes, "Option 60 contains binary/encrypted bytes; preserved verbatim as hex")
		}
	}
	if v12, ok := msg.Options[12]; ok && len(v12) > 0 {
		res.Hostname = strings.TrimRight(string(v12), "\x00")
	}
	if v61, ok := msg.Options[61]; ok && len(v61) > 0 {
		res.ClientID = "hex:" + hex.EncodeToString(v61)
	}
	if v55, ok := msg.Options[55]; ok && len(v55) > 0 {
		res.ParamReqList = hex.EncodeToString(v55)
	}
	// Preserve any non-standard extra options (e.g. Option 57, Option 125 Vendor-Identifying, etc.)
	skip := map[uint8]bool{12: true, 50: true, 53: true, 54: true, 55: true, 60: true, 61: true}
	for code, val := range msg.Options {
		if !skip[code] && len(val) > 0 {
			res.ExtraOptions[code] = "hex:" + hex.EncodeToString(val)
		}
	}
	if len(res.ExtraOptions) == 0 {
		res.ExtraOptions = nil
	}
	c.result = res
	c.syncRoutes()
	c.logf("[完成] 成功克隆 IPoE (DHCP) 机顶盒身份 (MAC=%s, VLAN=%d, Opt60=%d bytes)", stbMAC, f.VLANID, len(msg.Options[60]))
}

func (c *Cloner) syncRoutes() {
	if c.result == nil || len(c.routes) == 0 {
		return
	}
	out := make([]string, 0, len(c.routes))
	for cidr := range c.routes {
		out = append(out, cidr)
	}
	c.result.DHCPRoutes = out
}

// FromPCAP extracts a complete STB profile offline from a .pcap or .pcapng stream.
func FromPCAP(r io.Reader) (*Result, error) {
	frames, err := ReadPCAPFrames(r)
	if err != nil {
		return nil, err
	}
	cloner := NewCloner(nil, nil, nil)
	for _, fr := range frames {
		cloner.ProcessFrame(fr)
	}
	if cloner.Result() == nil {
		return nil, fmt.Errorf("未在抓包文件中发现有效的机顶盒 PPPoE PAP 或 IPoE DHCP 认证报文（共扫描 %d 帧）", len(frames))
	}
	return cloner.Result(), nil
}
