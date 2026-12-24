# Multi-Language SQL and Redis Offline Replay Suite

This fixture verifies capture and offline replay of HTTPS, PostgreSQL v3, MySQL v10, and Redis RESP2 and RESP3 in `sp-obi`. None of the application containers install an OpenTelemetry or Softprobe SDK.

## Architecture

Each runtime runs alongside an `sp-obi` sidecar sharing its PID and network namespaces on the isolated `sp-obi-multilang` Docker network.

| Service | Runtime and Drivers | Host Port | Protocols Exercised |
| --- | --- | --- | --- |
| `multilang-py` | Python FastAPI, `asyncpg`, `redis.asyncio` | `127.0.0.1:28081` | PostgreSQL Extended Query binary rows, Redis `GET`, `SET`, `MGET`, bulk nil |
| `multilang-node` | Node.js Express, `pg`, `mysql2/promise` | `127.0.0.1:28082` | PostgreSQL Extended Query text rows, MySQL `COM_STMT_PREPARE` and `COM_STMT_EXECUTE` |
| `multilang-go` | Go `net/http`, `pgxpool`, `go-sql-driver/mysql`, `go-redis/v9` | `127.0.0.1:28083` | PostgreSQL extended and simple queries, HTTPS, MySQL prepared binary rows, Redis RESP3 `HELLO 3`, `GET`, `HSET`, `HGETALL` |
| `multilang-backend` | `sp-backend:local` | `127.0.0.1:28090` | OTLP trace ingestion, mock lookup, and HTTP replay runner |

PostgreSQL, MySQL, Redis, and MongoDB run without host port bindings so the suite never collides with local developer stacks.

PostgreSQL replay uses strict matching for both simple and extended queries. If a query binds a different ID, Arex requires a recording for that ID. MySQL keeps its existing last-value lookup.

On cold replay, OBI leaves unknown parameter types unspecified for pgx’s default cached statements so Go can bind integers. Other clients, including asyncpg, keep the text fallback to avoid a database lookup for an unknown type.

## Run the Suite

Make sure OpenSSL, `sp-backend:local`, the `sp` CLI, and an `sp-obi` test image are available on the host.

```bash
chmod +x pkg/softprobe/testdata/multilang/run-multilang-e2e.sh
VERIFY_ARTIFACT_DIR=/tmp/verify-arex-obi-multilang \
  ./pkg/softprobe/testdata/multilang/run-multilang-e2e.sh
```

## Go HTTPS trust

The runner generates a temporary certificate for the local fare service. Only OBI trusts that certificate. The Go client uses normal hostname and chain verification, so a successful checkout requires the OBI proxy to present a certificate signed by its own CA.

To use the same setup with a Linux Go application that uses system roots, give each app and OBI pair a private volume. Mount it at `/tmp` in the OBI container and read-only at `/run/obi` in the app. Link `/etc/ssl/certs/sp-obi-ca.pem` in the app to `/run/obi/sp-obi-ca.pem`. This adds only OBI's public certificate and preserves the other system roots. Keep the volume separate from the host trust store and other apps.

Wait for OBI to write the certificate and attach before the first HTTPS request. Go caches system roots, so restart the app with its sidecar when OBI rotates the CA. Apps that set a custom root pool must add the public certificate to that pool.

## What the Runner Proves

1. Before opening the recording window, the runner checks that a Python quote and its PostgreSQL and Redis calls share one recorded trace. Live recording then sends 20 concurrent requests per runtime, totaling 60 requests, through `sp-obi` against live `multilang-postgres`, `multilang-mysql`, and `multilang-redis` containers.
2. Go uses pgx prepared statements for odd IDs and the simple protocol for even IDs. The runner checks the recorded HTTP, database and Redis operations in `multilang-ops.json`.
3. The runner stops all three data stores and the HTTPS fare service and records `running=false` in `offline-db-stopped.txt`.
4. `sp replay run --enable-mock --watch` replays the latest 20 cases per service in the original processes, excluding the earlier readiness probe. The runner reads each plan with `sp replay statistics` and saves the results in `multilang-replay.json`.
5. The runner recreates both Go and OBI, checks that the public CA changed and replays the same 20 Go cases with empty connection pools and no cached statement descriptions. All 80 replays must pass.
