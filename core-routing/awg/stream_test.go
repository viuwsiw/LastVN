package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

type impairedBind struct {
	conn.Bind
	mode    string
	packets atomic.Int64
}

func (b *impairedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.packets.Add(int64(len(bufs)))
	switch b.mode {
	case "drop":
		return nil
	case "queue":
		time.Sleep(time.Millisecond)
	}
	return b.Bind.Send(bufs, ep)
}

// Real userspace devices. Both the TUN and the datagram link stay in memory.
func TestStream(t *testing.T) {
	for _, mode := range []string{"clean", "queue", "drop"} {
		t.Run(mode, func(t *testing.T) {
			binds := bindtest.NewChannelBinds()
			link := &impairedBind{Bind: binds[0], mode: mode}
			binds[0] = link
			var nets [2]*netstack.Net
			var keys [2]*ecdh.PrivateKey
			ips := [2]netip.Addr{netip.MustParseAddr("10.55.0.1"), netip.MustParseAddr("10.55.0.2")}
			for i := range keys {
				k, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys[i] = k
			}
			for i := range binds {
				tun, n, err := netstack.CreateNetTUN([]netip.Addr{ips[i]}, nil, 1280)
				if err != nil {
					t.Fatal(err)
				}
				nets[i] = n
				d := device.NewDevice(tun, binds[i], device.NewLogger(device.LogLevelSilent, ""))
				defer d.Close()
				cfg := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s/32\nendpoint=127.0.0.1:%d\n", keys[i].Bytes(), keys[1-i].PublicKey().Bytes(), ips[1-i], i+1)
				if err = d.IpcSet(cfg); err != nil {
					t.Fatal(err)
				}
				if err = d.Up(); err != nil {
					t.Fatal(err)
				}
			}
			dst := netip.AddrPortFrom(ips[1], 8443)
			listener, err := nets[1].ListenTCPAddrPort(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			limit := 6 * time.Second
			if mode == "drop" {
				limit = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			client, err := nets[0].DialContextTCPAddrPort(ctx, dst)
			if mode == "drop" {
				if !errors.Is(ctx.Err(), context.DeadlineExceeded) || err == nil || link.packets.Load() == 0 {
					t.Fatal("expected timeout after datagram loss", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			deadline, _ := ctx.Deadline()
			client.SetDeadline(deadline)
			server.SetDeadline(deadline)
			payload := make([]byte, 1<<20)
			rand.Read(payload)
			results := make(chan error, 4)
			for _, c := range []io.ReadWriter{client, server} {
				go func() { _, err := io.Copy(c, bytes.NewReader(payload)); results <- err }()
				go func() {
					data := make([]byte, len(payload))
					_, err := io.ReadFull(c, data)
					if err == nil && !bytes.Equal(data, payload) {
						err = errors.New("data mismatch")
					}
					results <- err
				}()
			}
			for range 4 {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
