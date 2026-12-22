// Userspace AmneziaWG. Each authenticated inner address gets exactly one LastOS meter.
package main

import (
	"context"
	"encoding/json"
	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"time"
)

type link struct {
	ep     *channel.Endpoint
	events chan tun.Event
}

func (l *link) Name() (string, error)    { return "lastvn", nil }
func (l *link) File() *os.File           { return nil }
func (l *link) MTU() (int, error)        { return 1280, nil }
func (l *link) Events() <-chan tun.Event { return l.events }
func (l *link) BatchSize() int           { return 32 }
func (l *link) Close() error             { l.ep.Close(); close(l.events); return nil }
func (l *link) Read(b [][]byte, s []int, o int) (int, error) {
	p := l.ep.ReadContext(context.Background())
	if p == nil {
		return 0, io.EOF
	}
	// Only block for the first packet. Drain queued packets without a timer.
	n := 0
	for p != nil {
		size := 0
		for _, part := range p.AsSlices() {
			size += copy(b[n][o+size:], part)
		}
		p.DecRef()
		s[n] = size
		n++
		if n >= len(b) || n >= l.BatchSize() {
			break
		}
		p = l.ep.Read()
	}
	return n, nil
}
func (l *link) Write(b [][]byte, o int) (int, error) {
	for _, raw := range b {
		data := raw[o:]
		if len(data) == 0 {
			continue
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), data...))})
		switch data[0] >> 4 {
		case 4:
			l.ep.InjectInbound(header.IPv4ProtocolNumber, p)
		case 6:
			l.ep.InjectInbound(header.IPv6ProtocolNumber, p)
		}
		p.DecRef()
	}
	return len(b), nil
}

type meter struct {
	Port string
	UUID string
}
type routes map[string]meter

func (r routes) HandleTCP(c adapter.TCPConn) { go r.forward(c, c.ID(), false) }
func (r routes) HandleUDP(c adapter.UDPConn) { go r.forward(c, c.ID(), true) }
func (r routes) forward(c net.Conn, id *stack.TransportEndpointID, udp bool) {
	defer c.Close()
	m, ok := r[id.RemoteAddress.String()]
	if !ok {
		return
	}
	ip, ok := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !ok {
		return
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.String() == "92.243.74.67" || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return
	}
	dest := M.Socksaddr{Addr: ip, Port: id.LocalPort}
	v, e := vless.NewClient(m.UUID, "", nil)
	if e != nil {
		return
	}
	raw, e := net.DialTimeout("tcp4", "127.0.0.1:"+m.Port, 5*time.Second)
	if e != nil {
		return
	}
	defer raw.Close()
	var remote net.Conn
	if udp {
		remote, e = v.DialPacketConn(raw, dest)
	} else {
		remote, e = v.DialConn(raw, dest)
	}
	if e != nil {
		return
	}
	pump := func(dst, src net.Conn) {
		defer c.Close()
		defer raw.Close()
		buf := make([]byte, 32768)
		for {
			if udp {
				src.SetReadDeadline(time.Now().Add(2 * time.Minute))
			}
			n, err := src.Read(buf)
			if n > 0 {
				if _, e := dst.Write(buf[:n]); e != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go pump(c, remote)
	pump(remote, c)
}
func main() {
	var cfg struct {
		UAPI   string
		Routes routes
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	if json.NewDecoder(f).Decode(&cfg) != nil || len(cfg.Routes) == 0 {
		log.Fatal("invalid configuration")
	}
	f.Close()
	l := &link{channel.New(1024, 1280, ""), make(chan tun.Event, 1)}
	_, err = core.CreateStack(&core.Config{LinkEndpoint: l.ep, TransportHandler: cfg.Routes})
	if err != nil {
		log.Fatal(err)
	}
	d := device.NewDevice(l, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	if d.IpcSet(cfg.UAPI) != nil || d.Up() != nil {
		log.Fatal("AWG startup failed")
	}
	<-d.Wait()
}
