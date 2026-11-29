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
	"sync/atomic"
	"testing"
	"time"
)

func relayForTest(t *testing.T) (Endpoint, context.CancelFunc) {
	t.Helper()
	cert, pin, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", ServerTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- new(Relay).Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("relay shutdown left connections running")
		}
	})
	return Endpoint{Address: l.Addr().String(), Pin: pin}, cancel
}

func shareForTest(t *testing.T, relay Endpoint, target string, lifetime time.Duration) (Invitation, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan Invitation, 1)
	done := make(chan error, 1)
	go func() { done <- Share(ctx, relay, target, lifetime, func(i Invitation) { ready <- i }) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("share shutdown left connections running")
		}
	})
	select {
	case i := <-ready:
		return i, cancel
	case err := <-done:
		t.Fatalf("share failed: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("share never became ready")
	}
	return Invitation{}, cancel
}

func connectForTest(t *testing.T, i Invitation) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := Connect(ctx, i)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestForwardHTTP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/echo" {
			http.Error(w, "wrong request", 400)
			return
		}
		io.Copy(w, r.Body)
	}))
	defer origin.Close()
	relay, _ := relayForTest(t)
	i, _ := shareForTest(t, relay, strings.TrimPrefix(origin.URL, "http://"), time.Minute)
	decoded, err := ParseInvitation(i.Encode())
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Join(ctx, decoded, listener, func(err error) { t.Error(err) }) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("join did not stop")
		}
	}()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	payload := bytes.Repeat([]byte{0, 1, 127, 255, 's', 'p', 'l', 'i', 'c', 'e'}, 32768)
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			r, err := client.Post("http://"+listener.Addr().String()+"/echo", "application/octet-stream", bytes.NewReader(payload))
			if err != nil {
				t.Error(err)
				return
			}
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil || r.StatusCode != 200 || !bytes.Equal(body, payload) {
				t.Errorf("forwarded response corrupted: status=%d bytes=%d error=%v", r.StatusCode, len(body), err)
			}
		}()
	}
	workers.Wait()
}

func TestRejectBadInvitationsBeforeContactingService(t *testing.T) {
	var hits atomic.Int64
	var connections atomic.Int64
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	origin.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	origin.Start()
	defer origin.Close()
	relay, _ := relayForTest(t)
	i, _ := shareForTest(t, relay, strings.TrimPrefix(origin.URL, "http://"), time.Minute)
	for _, kind := range []string{"secret", "host identity", "relay identity", "expired"} {
		t.Run(kind, func(t *testing.T) {
			bad := i
			switch kind {
			case "secret":
				bad.Secret = token()
			case "host identity":
				bad.HostPin = strings.Repeat("0", 64)
			case "relay identity":
				bad.Relay.Pin = strings.Repeat("0", 64)
			case "expired":
				bad.Expires = time.Now().Add(-time.Second).UnixMilli()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			c, err := Connect(ctx, bad)
			if err == nil {
				c.Close()
				t.Fatal("invalid invitation accepted")
			}
		})
	}
	if connections.Load() != 0 {
		t.Fatal("invalid invitation connected to the service")
	}
	c := connectForTest(t, i)
	fmtRequest := "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, fmtRequest)
	if _, err := io.ReadAll(c); err != nil || hits.Load() != 1 {
		t.Fatalf("valid invitation did not reach exactly one service request: hits=%d error=%v", hits.Load(), err)
	}
}

func TestHalfClose(t *testing.T) {
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		c, err := origin.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		if err == nil {
			c.Write(append([]byte("after EOF: "), b...))
		}
	}()
	relay, _ := relayForTest(t)
	i, _ := shareForTest(t, relay, origin.Addr().String(), time.Minute)
	c := connectForTest(t, i)
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, "request")
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "after EOF: request" {
		t.Fatalf("half-close lost the response: %q, %v", b, err)
	}
}

func TestActiveConnectionEnds(t *testing.T) {
	for _, reason := range []string{"host shutdown", "relay shutdown", "expiration"} {
		t.Run(reason, func(t *testing.T) {
			origin, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer origin.Close()
			go func() {
				for {
					c, err := origin.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						c.SetDeadline(time.Now().Add(5 * time.Second))
						io.Copy(c, c)
					}()
				}
			}()
			relay, stopRelay := relayForTest(t)
			lifetime := time.Minute
			if reason == "expiration" {
				lifetime = 3 * time.Second
			}
			i, stopHost := shareForTest(t, relay, origin.Addr().String(), lifetime)
			i.Expires += time.Hour.Milliseconds()
			c := connectForTest(t, i)
			c.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(c, "alive")
			b := make([]byte, 5)
			if _, err := io.ReadFull(c, b); err != nil || string(b) != "alive" {
				t.Fatalf("connection was not active: %q %v", b, err)
			}
			switch reason {
			case "host shutdown":
				stopHost()
			case "relay shutdown":
				stopRelay()
			}
			_, err = c.Read(b)
			if err == nil {
				t.Fatal("connection survived shutdown")
			}
			if e, ok := err.(net.Error); ok && e.Timeout() {
				t.Fatal("connection timed out instead of closing")
			}
		})
	}
}

func TestUnavailableService(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	relay, _ := relayForTest(t)
	i, _ := shareForTest(t, relay, address, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := Connect(ctx, i)
	if err == nil {
		c.Close()
		t.Fatal("unavailable service reported ready")
	}
	if err.Error() != "shared service unavailable" {
		t.Fatalf("unexpected failure: %v", err)
	}
}
