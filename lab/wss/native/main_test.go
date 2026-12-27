package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestBoundaries(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	peer, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	sock, err := net.DialUDP("udp4", addr, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	done := make(chan error, 2)
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			done <- err
			return
		}
		defer ws.Close()
		go func() { done <- upload(ws, sock) }()
		done <- download(ws, sock)
	}))
	defer host.Close()
	client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(host.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	until := time.Now().Add(5 * time.Second)
	peer.SetDeadline(until)
	client.SetReadDeadline(until)
	buf := make([]byte, maxMessage)
	for _, size := range []int{32, 16416, 65507, 148} {
		want := bytes.Repeat([]byte{byte(size)}, size)
		if err := client.WriteMessage(websocket.BinaryMessage, want); err != nil {
			t.Fatal(err)
		}
		n, from, err := peer.ReadFromUDP(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("WS to UDP length=%d want=%d err=%v", n, size, err)
		}
		if _, err := peer.WriteToUDP(want, from); err != nil {
			t.Fatal(err)
		}
		kind, got, err := client.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage || !bytes.Equal(got, want) {
			t.Fatalf("UDP to WS length=%d want=%d err=%v", len(got), size, err)
		}
	}
	if err := client.WriteMessage(websocket.TextMessage, []byte("reject")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || err.Error() != "non-binary message" {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no rejection")
	}
}
