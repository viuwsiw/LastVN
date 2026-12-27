// Linux namespace benchmark only. No public listen address or production endpoints.
package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const (
	path       = "/lastvn-wg6"
	maxMessage = 65535
	udpBuffer  = 4 << 20
	heartbeat  = 20 * time.Second
)

// Keep the kernel queue equal to the buffered Python arm without changing
// host sysctls. The isolated CI process has CAP_NET_ADMIN in its namespace.
func configureUDP(c *net.UDPConn) error {
	if err := c.SetReadBuffer(udpBuffer); err != nil {
		return err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var size int
	var opErr error
	err = raw.Control(func(fd uintptr) {
		get := func() (int, error) {
			return syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		}
		size, opErr = get()
		if opErr == nil && size < udpBuffer*2 {
			opErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, udpBuffer)
			if opErr == nil {
				size, opErr = get()
			}
		}
	})
	if err != nil {
		return err
	}
	if opErr != nil {
		return opErr
	}
	log.Printf("native SO_RCVBUF=%d", size)
	if size != udpBuffer*2 {
		return errors.New("unexpected kernel receive buffer")
	}
	return nil
}

func upload(ws *websocket.Conn, udp *net.UDPConn) error {
	buf := make([]byte, maxMessage)
	for {
		n, err := udp.Read(buf)
		if err != nil {
			return err
		}
		if err := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
			return err
		}
	}
}

func download(ws *websocket.Conn, udp *net.UDPConn) error {
	buf := make([]byte, maxMessage+1)
	ws.SetReadLimit(maxMessage)
	renew := func(string) error {
		return ws.SetReadDeadline(time.Now().Add(3 * heartbeat))
	}
	ws.SetPongHandler(renew)
	if err := renew(""); err != nil {
		return err
	}
	for {
		kind, reader, err := ws.NextReader()
		if err != nil {
			return err
		}
		if kind != websocket.BinaryMessage {
			return errors.New("non-binary message")
		}
		// Read one complete message, even when fragmented across WS frames.
		n, err := io.ReadFull(reader, buf)
		if err != io.ErrUnexpectedEOF && err != io.EOF {
			if err == nil {
				return errors.New("oversized message")
			}
			return err
		}
		if _, err := udp.Write(buf[:n]); err != nil {
			return err
		}
	}
}

func bridge(ws *websocket.Conn, port int) error {
	defer ws.Close()
	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	udp, err := net.DialUDP("udp4", local, &net.UDPAddr{IP: local.IP, Port: 51877})
	if err != nil {
		return err
	}
	defer udp.Close()
	if err := configureUDP(udp); err != nil {
		return err
	}
	done := make(chan error, 2)
	go func() { done <- upload(ws, udp) }()
	go func() { done <- download(ws, udp) }()
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ticker.C:
			if err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); err != nil {
				return err
			}
		}
	}
}

func server(w http.ResponseWriter, r *http.Request) {
	upgrader := websocket.Upgrader{ReadBufferSize: 65536, WriteBufferSize: 65536}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	log.Printf("RU bridge ended: %v", bridge(ws, 0))
}

func client() error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		ReadBufferSize:   65536,
		WriteBufferSize:  65536,
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp6", "[fd12::2]:19450")
		},
	}
	// TLS uses the URL hostname and the disposable CA in SSL_CERT_FILE.
	ws, _, err := dialer.Dial("wss://lab.invalid:19450"+path, nil)
	if err != nil {
		return err
	}
	return bridge(ws, 51878)
}

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "de" && os.Args[1] != "ru") {
		log.Fatal("usage: native de|ru")
	}
	if os.Args[1] == "ru" {
		mux := http.NewServeMux()
		mux.HandleFunc(path, server)
		s := &http.Server{Addr: "127.0.0.1:19451", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		log.Fatal(s.ListenAndServe())
	}
	log.Fatal(client())
}
