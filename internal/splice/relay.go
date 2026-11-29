package splice

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

type pending struct {
	host     chan net.Conn
	done     chan struct{}
	attached bool
}

type session struct {
	ctx      context.Context
	owner    string
	requests chan string
	slots    chan struct{}
	mu       sync.Mutex
	pending  map[string]*pending
}

type Relay struct {
	mu       sync.Mutex
	sessions map[string]*session
}

func (r *Relay) Serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 256)
	for {
		c, err := listener.Accept()
		if err != nil {
			cancel()
			if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				r.handle(ctx, c)
			}()
		default:
			c.Close()
		}
	}
}

func (r *Relay) handle(ctx context.Context, c net.Conn) {
	c.SetDeadline(time.Now().Add(setupTimeout))
	m, err := readMessage(c)
	if err != nil {
		return
	}
	if m.Op == "share" {
		r.share(ctx, c, m)
		return
	}
	r.mu.Lock()
	s := r.sessions[m.Session]
	r.mu.Unlock()
	if s == nil || s.ctx.Err() != nil {
		writeMessage(c, message{Error: "share unavailable"})
		return
	}
	stop := context.AfterFunc(s.ctx, func() { c.Close() })
	defer stop()
	switch m.Op {
	case "join":
		r.join(c, s)
	case "attach":
		r.attach(c, s, m)
	default:
		writeMessage(c, message{Error: "unknown operation"})
	}
}

func (r *Relay) share(ctx context.Context, c net.Conn, m message) {
	expiry := time.UnixMilli(m.Expires)
	if !expiry.After(time.Now()) || expiry.After(time.Now().Add(24*time.Hour)) {
		writeMessage(c, message{Error: "share lifetime must be between one second and 24 hours"})
		return
	}
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	id := token()
	s := &session{ctx: ctx, owner: token(), requests: make(chan string, 32), slots: make(chan struct{}, 32), pending: make(map[string]*pending)}
	r.mu.Lock()
	if r.sessions == nil {
		r.sessions = make(map[string]*session)
	}
	if len(r.sessions) >= 64 {
		r.mu.Unlock()
		writeMessage(c, message{Error: "relay share limit reached"})
		return
	}
	r.sessions[id] = s
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.sessions, id)
		r.mu.Unlock()
	}()
	if writeMessage(c, message{Op: "shared", Session: id, Owner: s.owner}) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		readMessage(c)
		cancel()
		close(done)
	}()
	defer func() {
		cancel()
		c.Close()
		<-done
	}()
	for {
		select {
		case id := <-s.requests:
			c.SetWriteDeadline(time.Now().Add(setupTimeout))
			if writeMessage(c, message{Op: "incoming", Conn: id}) != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (r *Relay) join(c net.Conn, s *session) {
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		writeMessage(c, message{Error: "share connection limit reached"})
		return
	}
	id := token()
	p := &pending{host: make(chan net.Conn, 1), done: make(chan struct{})}
	s.mu.Lock()
	s.pending[id] = p
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		close(p.done)
	}()
	select {
	case s.requests <- id:
	case <-s.ctx.Done():
		return
	}
	timer := time.NewTimer(setupTimeout)
	defer timer.Stop()
	select {
	case host := <-p.host:
		if writeMessage(c, message{Op: "ready"}) != nil || writeMessage(host, message{Op: "ready"}) != nil {
			return
		}
		c.SetDeadline(time.Time{})
		host.SetDeadline(time.Time{})
		bridge(c, host)
	case <-timer.C:
		writeMessage(c, message{Error: "host did not connect"})
	case <-s.ctx.Done():
	}
}

func (r *Relay) attach(c net.Conn, s *session, m message) {
	if subtle.ConstantTimeCompare([]byte(m.Owner), []byte(s.owner)) != 1 {
		writeMessage(c, message{Error: "attachment rejected"})
		return
	}
	s.mu.Lock()
	p := s.pending[m.Conn]
	if p == nil || p.attached {
		s.mu.Unlock()
		writeMessage(c, message{Error: "connection unavailable"})
		return
	}
	p.attached = true
	p.host <- c
	s.mu.Unlock()
	select {
	case <-p.done:
	case <-s.ctx.Done():
	}
}

func bridge(a, b net.Conn) {
	var workers sync.WaitGroup
	for _, pair := range [][2]net.Conn{{a, b}, {b, a}} {
		workers.Add(1)
		go func(dst, src net.Conn) {
			defer workers.Done()
			_, err := io.Copy(dst, src)
			if err != nil {
				a.Close()
				b.Close()
				return
			}
			if c, ok := dst.(interface{ CloseWrite() error }); ok {
				c.CloseWrite()
			} else {
				dst.Close()
			}
		}(pair[0], pair[1])
	}
	workers.Wait()
}
