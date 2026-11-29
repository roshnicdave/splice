package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/roshnicdave/splice/internal/splice"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "splice:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: splice relay | share [flags] localhost:PORT | join [flags] INVITATION")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "relay":
		address := fs.String("listen", "127.0.0.1:7443", "TLS listening address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("relay accepts only --listen")
		}
		cert, pin, err := splice.NewIdentity()
		if err != nil {
			return err
		}
		listener, err := tls.Listen("tcp", *address, splice.ServerTLS(cert))
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Fprintf(os.Stderr, "Relay listening on %s\nRelay key: %s\n", listener.Addr(), pin)
		return new(splice.Relay).Serve(ctx, listener)
	case "share":
		address := fs.String("relay", "127.0.0.1:7443", "relay host:port")
		pin := fs.String("relay-pin", "", "relay SHA-256 key fingerprint")
		expires := fs.Duration("expires", time.Hour, "share lifetime, from 1s to 24h")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: splice share --relay HOST:PORT --relay-pin KEY [--expires 1h] localhost:PORT")
		}
		return splice.Share(ctx, splice.Endpoint{Address: *address, Pin: *pin}, fs.Arg(0), *expires, func(i splice.Invitation) {
			fmt.Fprintln(os.Stdout, i.Encode())
			fmt.Fprintf(os.Stderr, "Sharing %s until %s. Ctrl-C revokes access.\n", fs.Arg(0), time.UnixMilli(i.Expires).Format(time.RFC3339))
		})
	case "join":
		address := fs.String("listen", "localhost:8080", "local loopback listening address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: splice join [--listen localhost:8080] INVITATION")
		}
		i, err := splice.ParseInvitation(fs.Arg(0))
		if err != nil {
			return err
		}
		local, err := splice.LoopbackAddress(*address)
		if err != nil {
			return err
		}
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		probe, err := splice.Connect(probeCtx, i)
		cancel()
		if err != nil {
			return err
		}
		probe.Close()
		listener, err := net.Listen("tcp", local)
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Fprintf(os.Stderr, "Listening on %s until %s\n", listener.Addr(), time.UnixMilli(i.Expires).Format(time.RFC3339))
		return splice.Join(ctx, i, listener, func(err error) { fmt.Fprintln(os.Stderr, "Connection:", err) })
	case "help", "--help", "-h":
		fmt.Fprintln(os.Stdout, "Splice forwards a private TCP service through an encrypted relay connection.\n\nCommands:\n  relay  Run a relay\n  share  Share one loopback service\n  join   Open an invitation\n\nRun splice COMMAND --help for flags. Flags precede positional arguments.")
		return nil
	default:
		return fmt.Errorf("unknown command %q; run splice --help", args[0])
	}
}
