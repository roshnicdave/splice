package splice

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordedListener struct {
	net.Listener
	mu    sync.Mutex
	bytes bytes.Buffer
}

type recordedConn struct {
	net.Conn
	listener *recordedListener
}

func (l *recordedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordedConn{Conn: c, listener: l}, nil
}

func (c *recordedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.listener.mu.Lock()
	c.listener.bytes.Write(b[:n])
	c.listener.mu.Unlock()
	return n, err
}

func (c *recordedConn) CloseWrite() error {
	return c.Conn.(interface{ CloseWrite() error }).CloseWrite()
}

func TestRelayDoesNotReceivePlaintext(t *testing.T) {
	const request = "GET /private-splice-request-marker HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
	const response = "private-splice-response-marker"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, response)
	}))
	defer origin.Close()
	cert, pin, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", ServerTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	recorded := &recordedListener{Listener: l}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- new(Relay).Serve(ctx, recorded) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("recording relay did not stop")
		}
	}()
	i, stop := shareForTest(t, Endpoint{Address: l.Addr().String(), Pin: pin}, strings.TrimPrefix(origin.URL, "http://"), time.Minute)
	defer stop()
	c := connectForTest(t, i)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(c, request); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(c)
	if err != nil || !bytes.Contains(body, []byte(response)) {
		t.Fatalf("private response did not reach guest: %v", err)
	}
	recorded.mu.Lock()
	defer recorded.mu.Unlock()
	wire := recorded.bytes.Bytes()
	if !bytes.Contains(wire, []byte(i.Session)) {
		t.Fatal("capture did not observe relay coordination")
	}
	for _, secret := range []string{i.Secret, request, response} {
		if bytes.Contains(wire, []byte(secret)) {
			t.Fatal("relay observed plaintext or access secret")
		}
	}
}
