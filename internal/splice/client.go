package splice

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"
)

func Share(ctx context.Context, relay Endpoint, target string, lifetime time.Duration, ready func(Invitation)) error {
	target, err := LoopbackAddress(target)
	if err != nil {
		return err
	}
	if lifetime < time.Second || lifetime > 24*time.Hour {
		return errors.New("share lifetime must be between one second and 24 hours")
	}
	expires := time.Now().Add(lifetime).UnixMilli()
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(expires))
	defer cancel()
	cert, pin, err := NewIdentity()
	if err != nil {
		return err
	}
	c, err := dial(ctx, relay)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	r, err := exchange(c, message{Op: "share", Expires: expires}, "shared")
	if err != nil {
		return err
	}
	c.SetDeadline(time.Time{})
	owner := r.Owner
	i := Invitation{Version: 1, Relay: relay, Session: r.Session, HostPin: pin, Secret: token(), Expires: expires}
	ready(i)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	slots := make(chan struct{}, 32)
	for {
		r, err := readMessage(c)
		if err != nil {
			if ctx.Err() != nil || !time.Now().Before(time.UnixMilli(expires)) {
				return nil
			}
			return err
		}
		if r.Op != "incoming" {
			return errors.New("unexpected relay event")
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func(id string) {
				defer workers.Done()
				defer func() { <-slots }()
				serveConnection(ctx, relay, i, owner, id, target, cert)
			}(r.Conn)
		case <-ctx.Done():
			return nil
		}
	}
}

func serveConnection(ctx context.Context, relay Endpoint, i Invitation, owner, id, target string, cert tls.Certificate) {
	c, err := dial(ctx, relay)
	if err != nil {
		return
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if _, err := exchange(c, message{Op: "attach", Session: i.Session, Owner: owner, Conn: id}, "ready"); err != nil {
		return
	}
	c.SetDeadline(time.Now().Add(setupTimeout))
	secure := tls.Server(c, ServerTLS(cert))
	if err := secure.HandshakeContext(ctx); err != nil {
		return
	}
	auth, err := readMessage(secure)
	if err != nil || auth.Op != "auth" || subtle.ConstantTimeCompare([]byte(auth.Secret), []byte(i.Secret)) != 1 {
		writeMessage(secure, message{Error: "invitation rejected"})
		return
	}
	d := net.Dialer{Timeout: setupTimeout}
	local, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		writeMessage(secure, message{Error: "shared service unavailable"})
		return
	}
	defer local.Close()
	stopLocal := context.AfterFunc(ctx, func() { local.Close() })
	defer stopLocal()
	if writeMessage(secure, message{Op: "authorized"}) != nil {
		return
	}
	c.SetDeadline(time.Time{})
	bridge(secure, local)
}

func Connect(ctx context.Context, i Invitation) (net.Conn, error) {
	if err := i.validate(); err != nil {
		return nil, err
	}
	c, err := dial(ctx, i.Relay)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	success := false
	defer func() {
		if !success {
			c.Close()
		}
	}()
	if _, err := exchange(c, message{Op: "join", Session: i.Session}, "ready"); err != nil {
		return nil, err
	}
	config, err := pinnedTLS(i.HostPin)
	if err != nil {
		return nil, err
	}
	secure := tls.Client(c, config)
	if err := secure.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if _, err := exchange(secure, message{Op: "auth", Secret: i.Secret}, "authorized"); err != nil {
		return nil, err
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	success = true
	return secure, nil
}

func Join(ctx context.Context, i Invitation, listener net.Listener, onError func(error)) error {
	if err := i.validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(i.Expires))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	slots := make(chan struct{}, 32)
	for {
		c, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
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
				remote, err := Connect(ctx, i)
				if err != nil {
					onError(err)
					return
				}
				defer remote.Close()
				stopRemote := context.AfterFunc(ctx, func() { remote.Close() })
				defer stopRemote()
				bridge(c, remote)
			}()
		default:
			c.Close()
		}
	}
}
