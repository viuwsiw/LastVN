package main

import (
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"testing"
)

func TestReadBatch(t *testing.T) {
	l := link{ep: channel.New(128, 1280, "")}
	b := make([][]byte, 64)
	sizes := make([]int, 64)
	var ps stack.PacketBufferList
	for i := range b {
		b[i] = make([]byte, 64)
		if i < 33 {
			ps.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte{byte(i), 1})}))
		}
	}
	if n, _ := l.ep.WritePackets(ps); n != 33 {
		t.Fatal(n)
	}
	ps.DecRef()
	for batch, want := range []int{32, 1} {
		n, err := l.Read(b, sizes, 16)
		if err != nil || n != want {
			t.Fatal(n, err)
		}
		for i := 0; i < n; i++ {
			if sizes[i] != 2 || int(b[i][16]) != batch*32+i {
				t.Fatal(i, b[i][16])
			}
		}
	}
}
