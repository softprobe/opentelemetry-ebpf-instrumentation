# Softprobe Protocol Support

Softprobe only records protocols with an explicit egress handler. Any other
protocol is passed through to the original destination without modification.

## Support matrix

| Protocol | Record / Replay | Notes |
|---|---|---|
| HTTP/1.1 (plaintext) | Semantic | Request/response headers and body; captures truncated at `max_body_bytes` |
| HTTP/2 (plaintext) | Partial | HTTP/2 requests are handled by the HTTP handler; streaming/concurrency semantics are not fully modeled |
| HTTPS (TLS MITM) | Semantic | Requires clients to trust the OBI ephemeral CA; see deployment notes |
| MySQL | Semantic (plaintext) | Prepared statements supported; TLS-only clients are not supported in the current proxy path |
| PostgreSQL | Semantic (plaintext) | Simple and extended query protocols supported; `SSLRequest` is currently answered with `N` (plaintext) |
| Redis | Semantic (plaintext) | RESP2/RESP3, inline commands, pooled connections; TLS is currently blind-passthrough only |
| gRPC | Best effort (HTTP/2) | Captured as HTTP/2 frames; not a semantic gRPC adapter, and streaming replay has limitations |
| Kafka, MongoDB, NATS, AMQP, others | Passthrough | Not recorded/replayed; traffic is forwarded unchanged |

## Unknown protocol discovery

For an egress connection that no handler claims, Softprobe always forwards the
connection with a raw TCP splice. With `softprobe.unknown_protocol_policy: log`
(default `passthrough`), it also records one observation per destination and
preamble fingerprint (bounded LRU, no raw payload logged):

- PID, destination address/port, bounded preamble fingerprint and length, count;
- exposed under the `softprobe` status object on `/healthz`.

This is intended for staging dependency discovery before deciding whether a new
protocol handler should be added. Never configure the policy to log raw
payloads; credentials can appear in protocol handshakes (for example Redis
`AUTH`).

## Handler dispatch rules

Handlers declare support via `CanHandle(preamble, origPort)`. When a handler
rejects a preamble, the connection falls through to the next handler and then to
raw passthrough. In particular:

- Redis only claims port 6379 traffic when the preamble matches a RESP array or
  a recognized inline Redis command (an empty preamble on port 6379 is still
  treated as a pending Redis connection);
- PostgreSQL only claims a recognized startup/SSLRequest preamble (or valid
  frame type on 5432); an unrecognized preamble is passed through;
- MySQL is server-first on port 3306, so port 3306 is claimed before the server
  greeting is parsed.

## Adding a protocol

Implement `OutgoingProtocolHandler` and register it with
`Runtime.RegisterProtocolHandler` (see `pkg/softprobe/egress_*.go`). New
handlers should include golden-corpus tests for record, offline replay, replay
miss/mustMock, malformed frames, and panic isolation. Update this matrix when a
handler is added.
