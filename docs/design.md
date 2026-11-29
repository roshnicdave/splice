# First increment

The target is one useful path: a guest reaches one host-configured TCP service through a relay, using an expiring invitation.

## Components

`cmd/splice` parses CLI inputs and handles process signals. `internal/splice` owns the protocol, relay sessions, identities, and forwarding. The clients and relay use the same binary. There are no third-party modules.

## Connection flow

1. The host generates an Ed25519 identity and connects to the relay using the operator-provided key fingerprint.
2. The host sends `share` with an absolute expiration in Unix milliseconds. The relay allocates a random session ID and a separate owner credential. A persistent host control connection defines the session's lifetime.
3. The host creates an independent random access secret. Its invitation contains the relay endpoint and fingerprint, session ID, host fingerprint, secret, expiration, and format version. The owner credential stays between host and relay.
4. A guest sends `join` with the session ID on a new relay connection. The relay allocates a pending connection and sends `incoming` to the host.
5. The host opens a data connection and sends `attach` with its owner credential and the pending connection ID. The relay pairs the sockets and sends `ready` to both.
6. The guest and host perform a second TLS handshake through the paired sockets. The guest verifies the host public-key fingerprint from the invitation.
7. The guest sends `auth` with the access secret inside this inner TLS connection. The host checks it before opening the configured local target, then returns `authorized`.
8. Both clients forward application bytes. The relay forwards only the inner TLS stream. Each new application TCP connection repeats steps 4 through 8.

The CLI checks one connection before announcing that a join is ready. This also connects briefly to the target service.

## Trust boundaries

An invitation must come through a trusted channel. Its contents are not a proof of who sent it. Within that assumption, the host key pin authenticates the TLS peer and the random access secret authorizes service access. This first version grants the same permission to every holder of one share's invitation.

The relay key is pinned by the host from operator output. It is copied into the invitation for the guest. TLS uses explicit public-key verification rather than public certificate-authority validation; there is no unchecked TLS mode.

The host holds its actual expiration and fixed target locally. Extending the invitation's timestamp or changing relay behavior cannot extend host authorization. Closing the control connection removes the relay session and cancels its connections. The host also closes its connections independently when it stops.

## Decisions

| Choice | Reason and cost |
| --- | --- |
| Go standard library | Socket, TLS, signal, cancellation, and test support without dependency setup. |
| Relay first | Both clients need only outbound TCP connectivity. One reachable server is required and carries all traffic. |
| TLS on both layers | Outer TLS protects relay coordination. Inner TLS protects content and credentials from the relay. It adds handshake and record overhead. |
| Long random invitations | A 256-bit secret avoids implementing short-code cryptography. Invitations are less convenient to transcribe. |
| One socket pair per application connection | Avoids a custom stream multiplexer. It consumes additional sockets and handshakes. |
| Length-prefixed JSON coordination | Bounded, readable messages without buffering beyond the frame. Forwarded application bytes are not JSON encoded. |
| Loopback targets and listeners | Keeps the first permission model narrow and avoids accidental LAN exposure. |
| In-memory sessions | Temporary sessions do not need durable storage. Relay restart ends sessions and rotates its key. |

Control frames are limited to 4096 bytes and require protocol version 1. The relay permits 256 handled sockets, 64 sessions, and 32 pending or active connections per session. Each host and guest also permits 32 connection workers. Setup uses 10-second deadlines. Active connections can last until expiration, subject to peer and network failure.

Backpressure follows bounded socket buffers and synchronous copying. Each direction is copied independently. An EOF half-closes the destination's write side so a response can still travel back. Copy errors or session cancellation close the sockets.

## Failure semantics

Invalid invitations and wrong peer keys fail before a target service connection is opened. A stopped target returns `shared service unavailable`. A dropped tunnel closes the application connection. Splice does not replay requests, since doing so could repeat an application action.

Normal expiration and local Ctrl-C are successful process exits. Losing the relay unexpectedly is an error. There is no promise that changing network paths preserves an established connection.

## Verification scope

Go integration tests use TLS listeners and actual TCP services. The Python verifier separately launches the compiled CLI, a relay, hosts, guests, HTTP, and an echo service. No forwarding sockets or TLS handshakes are mocked.

The relay privacy test records traffic after the outer TLS layer is decrypted. It confirms that session routing is visible while the access secret and application request and response markers are absent.

`make verify-network` builds the Linux CLI and launches it in containers on two isolated Docker bridge networks. It first proves the guest cannot directly reach the host service, then verifies a 1 MiB transfer through a relay connected to both networks and checks host revocation. It removes its containers and networks. This check uses the official Python Alpine image for the HTTP service and probes.

Public-internet connectivity through consumer routers, adverse-network testing, larger load, persistent relay identities, operator access control, and direct-path negotiation are follow-up work. There is no claim of anonymity or independent security validation.
