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

- `blocking` failures:
  - with `capture.safety.enforce_system_capabilities: true`: OBI exits with an
    error;
  - otherwise: OBI logs a clear error, disables the Softprobe data plane, and
    continues in fail-open mode (business traffic remains direct).
- `proc_visibility` is a warning: egress capture can still work, but ingress
  app-port discovery may be incomplete. Enable hostPID and `CAP_SYS_PTRACE` /
  `CAP_DAC_READ_SEARCH` when ingress interception is required.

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

## TLS trust (current behavior)

Softprobe currently terminates TLS for HTTP interception with an ephemeral CA
written to `/tmp/sp-obi-ca.pem` by default. Clients that verify upstream
certificates must trust this CA or the TLS handshake fails:

- Java: the injected Java agent distributes the CA into the target trust store;
- Go: `SSL_CERT_FILE` / `SSL_CERT_DIR`;
- Node.js: `NODE_EXTRA_CA_CERTS`;
- Python: `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE`.

The CA is regenerated on restart. A configurable persistent CA and default
TLS passthrough policy are planned as a follow-up.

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
- `softprobe.record_rate` must be between `0` and `1`. `0` disables recording
  and exchange capture completely; values between `0` and `1` sample by trace
  ID (unknown/zero trace IDs still use client-port fallback capture while
  recording is enabled).
- `softprobe.excluded_ports` adds destination ports that must never be
  intercepted (up to 1024 ports), in addition to the proxy ports and loopback
  backend/vector ports detected automatically. Excluded-port targets bypass
  the Softprobe proxy and continue directly to their destination.
- The `softprobe` section of `/healthz` includes `active_conns`,
  `exchange_evictions`, `exchange_route_overflows`, `log_records_dropped`, and
  `mockers_dropped` counters. Non-zero drops mean an exporter queue or capture
  cache is saturated; reduce `max_body_bytes`/`record_rate` or tune the
  workload rather than letting recording silently degrade.

## Troubleshooting

| Symptom | Check |
|---|---|
| `softprobe preflight check failed` for `cgroup_v2` | Mount host cgroup v2 and set `capture.engine.cgroup_filesystem.path` |
| `failed attaching softprobe cgroup programs` | Run as root/privileged or grant the required capabilities |
| `dbName: default` / empty SQL parameters | Start OBI before the target application, or ensure OBI has discovered the target PID before the first DB connection |
| `softprobe unknown egress protocol, passing through` | Protocol is not covered by a Softprobe handler; traffic is passed through. Set `unknown_protocol_policy: log` to collect discovery metadata |
| `softprobe dataplane unhealthy, failing open` | New connections bypass the proxy; inspect the reason attribute and OBI logs |
