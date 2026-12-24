// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/helpers"
)

func withSoftprobePreflightTestEnv(
	t *testing.T,
	kernelErr error,
	caps *helpers.OSCapabilities,
	capsErr error,
	cgroup2Path string,
	arch string,
	procErr error,
) {
	t.Helper()
	origKernel := spKernelCheck
	origCaps := spGetCaps
	origCgroup := spIsCgroup2
	origArch := spArch
	origProc := spProcVisible
	t.Cleanup(func() {
		spKernelCheck = origKernel
		spGetCaps = origCaps
		spIsCgroup2 = origCgroup
		spArch = origArch
		spProcVisible = origProc
	})
	spKernelCheck = func() error { return kernelErr }
	spGetCaps = func() (*helpers.OSCapabilities, error) { return caps, capsErr }
	spIsCgroup2 = func(path string) bool { return path == cgroup2Path }
	spArch = arch
	spProcVisible = func() error { return procErr }
}

func fullCapabilities() *helpers.OSCapabilities {
	caps := helpers.OSCapabilities{}
	caps.Set(unix.CAP_SYS_ADMIN)
	return &caps
}

func findDiagnostic(diags []SoftprobeDiagnostic, check string) SoftprobeDiagnostic {
	for _, diag := range diags {
		if diag.Check == check {
			return diag
		}
	}
	return SoftprobeDiagnostic{}
}

func TestSoftprobePreflightAllOK(t *testing.T) {
	withSoftprobePreflightTestEnv(t, nil, fullCapabilities(), nil, "/sys/fs/cgroup", "arm64", nil)
	cfg := DefaultConfig
	diagnostics := CheckSoftprobePreflight(&cfg)
	for _, diag := range diagnostics {
		assert.NotEqual(t, SoftprobeDiagnosticError, diag.Status, diag)
		assert.False(t, diag.Blocking)
	}
	assert.Equal(t, SoftprobeDiagnosticOK, findDiagnostic(diagnostics, "kernel_btf").Status)
	assert.Equal(t, SoftprobeDiagnosticOK, findDiagnostic(diagnostics, "cgroup_v2").Status)
}

func TestSoftprobePreflightBlockingFailures(t *testing.T) {
	t.Run("kernel", func(t *testing.T) {
		withSoftprobePreflightTestEnv(t, errors.New("no btf"), fullCapabilities(), nil, "/sys/fs/cgroup", "arm64", nil)
		diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "kernel_btf")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
	})

	t.Run("arch", func(t *testing.T) {
		withSoftprobePreflightTestEnv(t, nil, fullCapabilities(), nil, "/sys/fs/cgroup", "riscv64", nil)
		diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "architecture")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
	})

	t.Run("configured cgroup path", func(t *testing.T) {
		withSoftprobePreflightTestEnv(t, nil, fullCapabilities(), nil, "/sys/fs/cgroup", "amd64", nil)
		cfg := DefaultConfig
		cfg.EBPF.CgroupFSPath = "/not/cgroup2"
		diag := findDiagnostic(CheckSoftprobePreflight(&cfg), "cgroup_v2")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
	})

	t.Run("missing cgroup v2", func(t *testing.T) {
		withSoftprobePreflightTestEnv(t, nil, fullCapabilities(), nil, "/other/path", "amd64", nil)
		diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "cgroup_v2")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
	})

	t.Run("capabilities", func(t *testing.T) {
		empty := helpers.OSCapabilities{}
		withSoftprobePreflightTestEnv(t, nil, &empty, nil, "/sys/fs/cgroup", "amd64", nil)
		diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "capabilities")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
		assert.Contains(t, diag.Message, "CAP_SYS_PTRACE")
	})

	t.Run("capabilities query error", func(t *testing.T) {
		withSoftprobePreflightTestEnv(t, nil, nil, errors.New("capget failed"), "/sys/fs/cgroup", "amd64", nil)
		diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "capabilities")
		assert.Equal(t, SoftprobeDiagnosticError, diag.Status)
		assert.True(t, diag.Blocking)
	})
}

func TestSoftprobePreflightProcVisibilityWarning(t *testing.T) {
	withSoftprobePreflightTestEnv(t, nil, fullCapabilities(), nil, "/sys/fs/cgroup", "amd64", errors.New("denied"))
	diag := findDiagnostic(CheckSoftprobePreflight(&DefaultConfig), "proc_visibility")
	assert.Equal(t, SoftprobeDiagnosticWarning, diag.Status)
	assert.False(t, diag.Blocking)
	require.NotEmpty(t, diag.Hint)
}
