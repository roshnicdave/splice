# Splice

- share a local TCP service with an expiring invitation
- end-to-end TLS; the relay forwards encrypted traffic
- Ctrl-C revokes access and closes active connections
- one Go binary, standard library only
- early version: relay connections only, no hosted relay

## Setup

Go 1.25+, then:

```sh
go build -o splice ./cmd/splice
```

## Use

Start a service:

```sh
python3 -m http.server 3000 --bind 127.0.0.1
```

Start the relay in another terminal:

```sh
./splice relay
```

Copy the printed relay key. Start sharing in another terminal:

```sh
./splice share --relay 127.0.0.1:7443 --relay-pin KEY --expires 1h localhost:3000
```

Send the printed `splice1.` invitation privately. The guest runs:

```sh
./splice join --listen localhost:8080 INVITATION
```

Open <http://localhost:8080>.

- flags go before the address or invitation
- both clients need to keep running
- anyone with the invitation can use it until it expires or you stop sharing
- only loopback services and guest listeners are supported
- the relay sees IP addresses and traffic timing

For different machines, run the relay on a reachable server:

```sh
./splice relay --listen :7443
```

Allow inbound TCP 7443 there. Use its hostname in `--relay`. Clients only need outbound connections.

- relay restart changes its key and ends every share
- no automatic reconnection or request replay
- relay has fixed connection limits, but no operator authentication or per-IP rate limits yet
- experimental; no independent security audit

## Checks

Go, Python 3, and a C compiler:

```sh
make verify
```

- formatting, no Go comments, vet, race detector
- actual CLI processes forwarding HTTP and TCP
- bad invitations, half-closes, expiry, revocation, shutdown
- Linux and macOS CI

With Docker or OrbStack running:

```sh
make verify-network
```

- host and guest on separate private Docker networks
- verifies direct access is blocked, then transfers through the relay
- checks host revocation; removes its containers and networks afterward
- not a public-internet or consumer-router NAT test

[Protocol and decisions](docs/design.md) · MIT
