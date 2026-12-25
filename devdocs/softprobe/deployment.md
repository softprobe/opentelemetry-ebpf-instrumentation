# Softprobe Deployment Notes

Softprobe runs inside OBI and attaches eBPF programs that redirect selected
application socket operations through an in-process proxy. Before a deployment,
check the environment requirements below.

## Environment matrix

| Requirement | Supported |
|---|---|
| OS | Linux |
| Architecture | `amd64`, `arm64` |
| Kernel | Linux >= 5.8, or RHEL-based 4.18 with eBPF backports |
| BTF | `CONFIG_DEBUG_INFO_BTF` (`/sys/kernel/btf/vmlinux`) |
| cgroup | cgroup v2 mounted at `/sys/fs/cgroup` or configured `capture.engine.cgroup_filesystem.path` |
| Runtime privileges | root, `CAP_SYS_ADMIN`, or `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN` + `CAP_SYS_PTRACE` + `CAP_DAC_READ_SEARCH` |
| Process visibility | `/proc/<pid>/fd` and `/proc/<pid>/net/tcp` visible for target processes (hostPID in Kubernetes) |

RHEL8 / CentOS 8 / Rocky 8 / AlmaLinux 8 are supported through their 4.18
backported eBPF patches. Other kernel versions below 5.8 are not supported.

## Startup preflight

When `extensions.obi.softprobe.enabled: true`, OBI runs a preflight check and
logs one line per check (`kernel_btf`, `architecture`, `cgroup_v2`,
`capabilities`, `proc_visibility`).

Preflight enforcement is controlled by `softprobe.preflight_mode`:

- `warn` (default): only hard failures disable Softprobe (or exit OBI when
  `capture.safety.enforce_system_capabilities: true`):
  - hard failures: `kernel_btf`, `architecture`, and `cgroup_v2` (explicitly
    configured path is not cgroup v2 or no cgroup v2 mount is detected);
  - soft failures (`capabilities` missing or capability query failure) are
    logged as warnings with hints and do not disable Softprobe; actual BPF
    loading/attach remains the source of truth.
- `strict`: restores the previous behavior where every `blocking` diagnostic
  (including capability failures) disables Softprobe, or exits when
  `enforce_system_capabilities: true`.
- `proc_visibility` is a warning in both modes: egress capture can still work,
  but ingress app-port discovery may be incomplete. Enable hostPID and
  `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH` when ingress interception is required.

The preflight check is diagnostic only. Actual BPF verifier loading and attach
remain the source of truth.

## cgroup v2 configuration

OBI attaches connect/sk_lookup/sockops programs to cgroup v2. In a container
with its own cgroup namespace, `/sys/fs/cgroup` only covers the OBI container.
Mount the host cgroup v2 hierarchy and point OBI at it:

```yaml
capture:
  engine:
    cgroup_filesystem:
      path: /sys/fs/cgroup/user.slice/user-1000.slice
```

Leave the path empty to auto-detect `/sys/fs/cgroup` or
`/sys/fs/cgroup/unified`.

## Kubernetes DaemonSet example

See `devdocs/softprobe/examples/daemonset.yaml`. The key settings are:

- `hostPID: true` and a privileged container (or the capability list above);
- host cgroup v2 mounted at `/host/sys/fs/cgroup` and referenced from
  `capture.engine.cgroup_filesystem.path`;
- `/sys/kernel/btf` and `/proc` readable from the host;
- when the health endpoint is enabled (v1 `health_check` /
  `OTEL_EBPF_HEALTH_CHECK_PORT`), point liveness/readiness probes at `/healthz`;
  its response includes a `softprobe` status object when Softprobe is enabled.

The health endpoint reports `proxy_healthy`, `fuse_open`,
`fail_open_transitions`, `panic_count`, listener addresses, and per-protocol
handler statistics. A fail-open state keeps business traffic direct; it is a
signal to restart or investigate OBI rather than to drop the pod's traffic.

## systemd example

```ini
[Unit]
Description=Softprobe OBI
After=network-online.target

[Service]
ExecStart=/usr/local/bin/obi -config /etc/obi/config.yaml
Restart=always
RestartSec=2
LimitNOFILE=1048576
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
```

Run the service as root or grant the capabilities above. `TimeoutStopSec`
should be at least the Softprobe `flush_timeout` (default 30s) so buffered
mocks and logs can drain.

## TLS interception policy

TLS interception is **off by default**: by default Softprobe passes TLS
connections through end to end without terminating them. Configure
`softprobe.tls_intercept` to opt hosts into HTTP(S) recording:

```yaml
softprobe:
  tls_intercept:
    mode: allowlist          # allowlist (default) | all
    hosts:                   # exact host, IP, or *.example.com (subdomains only)
      - api.example.com
      - "*.svc.example.com"
    ports: [443]             # only these destination ports may be intercepted
    passthrough_hosts: []    # always wins over hosts and mode: all
    ca_cert_file: ""         # optional persistent CA (must pair with ca_key_file)
    ca_key_file: ""
```

Decision order: active handshake-failure bypass → port not in `ports` →
`passthrough_hosts` match → `mode`/`hosts` match. Non-matching connections are
spliced raw from the first ClientHello byte, so clients that do not trust the
Softprobe CA or use certificate pinning keep working end to end.

Notes:

- `mode: allowlist` with an empty `hosts` list intercepts nothing. To keep the
  pre-policy behavior for all HTTPS recording, set `mode: all`.
- Only configure HTTP(S) ports. Database and Redis TLS ports are passed through
  raw and are not recorded (see `protocol-support.md`).
- When a client rejects the Softprobe CA (untrusted CA, certificate pinning) or
  an upstream TLS handshake fails (mTLS, untrusted upstream certificate), the
  handshake/request fails once, the `(destination, SNI)` pair is remembered for
  5 minutes, and subsequent connections to that pair are passed through raw.
  The first failing connection still needs a client retry, or add the host to
  `passthrough_hosts` to avoid the failure entirely.
- `ca_cert_file` / `ca_key_file` persist the interception CA across restarts
  (key written with mode `0600`). If they cannot be loaded, Softprobe logs an
  error, falls back to an ephemeral CA, and reports `ca_persistent: false` and
  `ca_last_error` in `/healthz`.
- Clients that verify upstream certificates must trust the configured CA:
  - Java: the injected Java agent distributes the CA into the target trust store;
  - Go: `SSL_CERT_FILE` / `SSL_CERT_DIR`;
  - Node.js: `NODE_EXTRA_CA_CERTS`;
  - Python: `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE`.
- Without persistent CA files the CA is regenerated on every restart.

## Fail-open boundary and client requirements

Fail-open (`proxy_healthy: false`, `fuse_open: true`) only affects **new
connections**: once the health gate is closed, new connections go directly to
their destination. Connections already established through the Softprobe proxy
stay attached to it; when OBI is frozen (`SIGSTOP`) they wait until the client
times out, and after a crash (`kill -9`) the first reuse may fail with a
connection reset. Softprobe does not forcibly close in-flight connections
because it cannot distinguish healthy traffic from stuck traffic.

Application and platform requirements:

- Database pools: set bounded connection `maxLifetime` / `idleTimeout`, connect
  and socket/read/write timeouts, connection validation, and retry broken
  connections. The timeout/retry must be short enough to create a **new**
  connection, which then follows the fail-open state.
- HTTP clients: configure dial, response-header, and idle timeouts; retry
  idempotent requests; bound keep-alive idle time so stale pooled connections
  are recycled.
- Operations: alert on the `softprobe` object in `/healthz`:
  - `proxy_healthy == false` for more than 30s;
  - `fuse_open == true` or `fuse_state != closed`;
  - `fail_open_transitions` increases within 5m;
  - `panic_count` increases;
  - `fuse_reopen_count` increases (half-open probe failed);
  - `tls.handshake_failures` / `tls.passthrough_bypass` grows unexpectedly.
  `fail_open_since` and `active_conns_at_fail_open` show when fail-open began
  and roughly how many existing egress connections remain pinned to the proxy.
- Recovery: `SIGCONT` or restarting OBI makes new connections use the proxy
  again. By default (`panic_fuse.cooldown: 0s`) `fuse_open` is a latch until
  OBI restarts. Configure controlled half-open recovery explicitly:

```yaml
softprobe:
  panic_fuse:
    threshold: 5          # panics that open the fuse
    window: 10s           # panic counting window
    cooldown: 0s          # 0s = permanent latch; >0 enables half-open probing
    probe_window: 30s     # stable window after a probe before closing the fuse
```

  When `cooldown > 0`, after the cooldown OBI reports healthy again for
  `probe_window` (`fuse_state: half_open`, `fuse_open: false`,
  `proxy_healthy: true`). Any panic during the probe reopens the fuse
  immediately and doubles the next cooldown, capped at 1 hour, to avoid probe
  flapping. Successful probes close the fuse, reset the backoff, and increment
  `fuse_recoveries`. Half-open recovery only applies to the panic fuse;
  listener/accept infrastructure failures stay fail-open until OBI is
  restarted.
- Kubernetes: `terminationGracePeriodSeconds` must exceed `softprobe.flush_timeout`
  (default 30s) so graceful shutdown can flush.

## Performance tuning

- `softprobe.max_body_bytes` bounds captured request/response payloads and the
  in-memory capture buffers used by live HTTP forwarding. Live forwarding is
  streamed; bodies above the cap are still forwarded in full to upstream and
  downstream, but recorded payloads are truncated at the cap.
- `softprobe.record_rate` samples recording by trace ID (`1.0` records all,
  `0.1` records ~10%). The egress proxy still parses protocol frames to forward
  traffic; sampling only skips span/mocker exchange capture for unsampled
  traces. Use a narrower capture rule or `max_body_bytes` when proxy parsing
  overhead dominates.
- `softprobe.unknown_protocol_policy: log` records bounded discovery metadata
  for unsupported egress protocols; it never logs raw payloads.
- `softprobe.record_rate` must be a finite value `>= 0`. Values between `0`
  and `1` sample by trace ID (unknown/zero trace IDs still use client-port
  fallback capture while recording is enabled); `0` disables recording and
  exchange capture completely. Values `> 1` are accepted for backward
  compatibility and clamped to `1.0` with a startup warning. Negative, NaN, or
  infinite values remain configuration errors.
- `softprobe.excluded_ports` adds destination ports that must never be
  intercepted (up to 1024 ports), in addition to the proxy ports and loopback
  backend/vector ports detected automatically. Excluded-port targets bypass
  the Softprobe proxy and continue directly to their destination.
- The `softprobe` section of `/healthz` includes `active_conns`,
  `exchange_evictions`, `exchange_route_overflows`, `log_records_dropped`,
  `mockers_dropped`, `fail_open_since`, `active_conns_at_fail_open`, and a
  `tls` object with interception/passthrough/bypass counters and CA state.
  Non-zero drops mean an exporter queue or capture cache is saturated; reduce
  `max_body_bytes`/`record_rate` or tune the workload rather than letting
  recording silently degrade.
- `softprobe.http_stream_idle_timeout` (default `60s`) bounds periods with no
  progress in either direction while streaming HTTP request/response bodies.
  Slow but progressing clients are not canceled by a fixed total timeout;
  stalled upstreams or clients are disconnected after the idle period.
- Streaming HTTP forwards force `Connection: close` and close the client
  connection when an upstream responds before the request body is fully
  consumed, preventing residual bodies from being parsed as the next request.

## Troubleshooting

| Symptom | Check |
|---|---|
| `softprobe preflight check failed` for `cgroup_v2` | Mount host cgroup v2 and set `capture.engine.cgroup_filesystem.path` |
| `failed attaching softprobe cgroup programs` | Run as root/privileged or grant the required capabilities |
| `dbName: default` / empty SQL parameters | Start OBI before the target application, or ensure OBI has discovered the target PID before the first DB connection |
| `softprobe unknown egress protocol, passing through` | Protocol is not covered by a Softprobe handler; traffic is passed through. Set `unknown_protocol_policy: log` to collect discovery metadata |
| `softprobe dataplane unhealthy, failing open` | New connections bypass the proxy; inspect the reason attribute, `active_conns_at_fail_open`, and OBI logs |
| HTTPS traffic is not recorded | TLS interception is opt-in: configure `softprobe.tls_intercept.hosts` or `mode: all` and make sure the destination port is in `ports` |
| First HTTPS connection fails, retry succeeds | Client does not trust the Softprobe CA or pins certificates; check `tls.handshake_failures` / `passthrough_bypass`, trust the CA, or add `passthrough_hosts` |
| Upstream returns 502 after TLS interception | Upstream handshake failed (mTLS or untrusted upstream certificate); subsequent connections are passed through, check `tls.upstream_handshake_failures` |
| Request hangs with slow clients | Raise `softprobe.http_stream_idle_timeout` for long quiet streams |
