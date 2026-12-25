// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/helpers"
)

const cgroup2Magic = 0x63677270

var (
	spKernelCheck = CheckOSSupport
	spGetCaps     = helpers.GetCurrentProcCapabilities
	spIsCgroup2   = func(path string) bool {
		var st unix.Statfs_t
		if err := unix.Statfs(path, &st); err != nil {
			return false
		}
		return st.Type == cgroup2Magic
	}
	spArch        = runtime.GOARCH
	spProcVisible = func() error {
		if _, err := os.ReadDir("/proc/self/fd"); err != nil {
			return err
		}
		f, err := os.Open("/proc/self/net/tcp")
		if err != nil {
			return err
		}
		_ = f.Close()
		return nil
	}
)

var softprobeRequiredCapabilities = []helpers.OSCapability{
	unix.CAP_BPF,
	unix.CAP_PERFMON,
	unix.CAP_NET_ADMIN,
	unix.CAP_SYS_PTRACE,
	unix.CAP_DAC_READ_SEARCH,
}

func CheckSoftprobePreflight(cfg *Config) []SoftprobeDiagnostic {
	if cfg == nil {
		cfg = &DefaultConfig
	}
	diagnostics := []SoftprobeDiagnostic{
		checkSoftprobeKernel(),
		checkSoftprobeArch(),
		checkSoftprobeCgroup(cfg),
		checkSoftprobeCapabilities(),
		checkSoftprobeProcVisibility(),
	}
	return diagnostics
}

func checkSoftprobeKernel() SoftprobeDiagnostic {
	if err := spKernelCheck(); err != nil {
		return SoftprobeDiagnostic{
			Check:        "kernel_btf",
			Status:       SoftprobeDiagnosticError,
			Blocking:     true,
			HardBlocking: true,
			Message:      err.Error(),
			Hint:         "Softprobe requires Linux >= 5.8 (or RHEL-based 4.18 with eBPF backports) and kernel BTF (CONFIG_DEBUG_INFO_BTF).",
		}
	}
	return SoftprobeDiagnostic{
		Check:   "kernel_btf",
		Status:  SoftprobeDiagnosticOK,
		Message: "kernel version and BTF are supported",
	}
}

func checkSoftprobeArch() SoftprobeDiagnostic {
	if spArch != "amd64" && spArch != "arm64" {
		return SoftprobeDiagnostic{
			Check:        "architecture",
			Status:       SoftprobeDiagnosticError,
			Blocking:     true,
			HardBlocking: true,
			Message:      fmt.Sprintf("unsupported architecture %q", spArch),
			Hint:         "Softprobe eBPF binaries are built for linux/amd64 and linux/arm64.",
		}
	}
	return SoftprobeDiagnostic{
		Check:   "architecture",
		Status:  SoftprobeDiagnosticOK,
		Message: fmt.Sprintf("architecture %s is supported", spArch),
	}
}

func checkSoftprobeCgroup(cfg *Config) SoftprobeDiagnostic {
	path := strings.TrimSpace(cfg.EBPF.CgroupFSPath)
	if path != "" {
		if !spIsCgroup2(path) {
			return SoftprobeDiagnostic{
				Check:        "cgroup_v2",
				Status:       SoftprobeDiagnosticError,
				Blocking:     true,
				HardBlocking: true,
				Message:      fmt.Sprintf("configured cgroup_filesystem.path %q is not a cgroup v2 mount", path),
				Hint:         "Mount the host cgroup v2 hierarchy and point capture.engine.cgroup_filesystem.path at it (or leave empty to auto-detect /sys/fs/cgroup).",
			}
		}
		return SoftprobeDiagnostic{
			Check:   "cgroup_v2",
			Status:  SoftprobeDiagnosticOK,
			Message: fmt.Sprintf("configured cgroup v2 path %q is usable", path),
		}
	}
	for _, candidate := range []string{"/sys/fs/cgroup", "/sys/fs/cgroup/unified"} {
		if spIsCgroup2(candidate) {
			return SoftprobeDiagnostic{
				Check:   "cgroup_v2",
				Status:  SoftprobeDiagnosticOK,
				Message: fmt.Sprintf("cgroup v2 detected at %q", candidate),
			}
		}
	}
	return SoftprobeDiagnostic{
		Check:        "cgroup_v2",
		Status:       SoftprobeDiagnosticError,
		Blocking:     true,
		HardBlocking: true,
		Message:      "no cgroup v2 mount found at /sys/fs/cgroup or /sys/fs/cgroup/unified",
		Hint:         "Softprobe attaches connect/sk_lookup/sockops programs to cgroup v2. Mount it and configure capture.engine.cgroup_filesystem.path when running in a cgroup namespace.",
	}
}

func checkSoftprobeCapabilities() SoftprobeDiagnostic {
	caps, err := spGetCaps()
	if err != nil {
		return SoftprobeDiagnostic{
			Check:    "capabilities",
			Status:   SoftprobeDiagnosticError,
			Blocking: true,
			Message:  fmt.Sprintf("unable to query process capabilities: %v", err),
			Hint:     "Run OBI as root or grant the required capabilities.",
		}
	}
	if caps == nil {
		return SoftprobeDiagnostic{
			Check:   "capabilities",
			Status:  SoftprobeDiagnosticWarning,
			Message: "process capabilities could not be inspected",
		}
	}
	if caps.Has(unix.CAP_SYS_ADMIN) {
		return SoftprobeDiagnostic{
			Check:   "capabilities",
			Status:  SoftprobeDiagnosticOK,
			Message: "CAP_SYS_ADMIN is present",
		}
	}
	var missing []string
	for _, capability := range softprobeRequiredCapabilities {
		if !caps.Has(capability) {
			missing = append(missing, capability.String())
		}
	}
	if len(missing) > 0 {
		return SoftprobeDiagnostic{
			Check:    "capabilities",
			Status:   SoftprobeDiagnosticError,
			Blocking: true,
			Message:  "missing required capabilities: " + strings.Join(missing, ", "),
			Hint:     "Run OBI as root/privileged or add the missing capabilities (Kubernetes: securityContext.capabilities.add or privileged: true).",
		}
	}
	return SoftprobeDiagnostic{
		Check:   "capabilities",
		Status:  SoftprobeDiagnosticOK,
		Message: "required capabilities are present",
	}
}

func checkSoftprobeProcVisibility() SoftprobeDiagnostic {
	if err := spProcVisible(); err != nil {
		return SoftprobeDiagnostic{
			Check:   "proc_visibility",
			Status:  SoftprobeDiagnosticWarning,
			Message: fmt.Sprintf("/proc/<pid>/fd and /proc/<pid>/net/tcp are not readable: %v", err),
			Hint:    "Enable hostPID/host process visibility and CAP_SYS_PTRACE/CAP_DAC_READ_SEARCH so ingress app ports can be discovered.",
		}
	}
	return SoftprobeDiagnostic{
		Check:   "proc_visibility",
		Status:  SoftprobeDiagnosticOK,
		Message: "/proc fd and tcp tables are readable",
	}
}
