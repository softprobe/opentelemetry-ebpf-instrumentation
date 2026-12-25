// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import "runtime"

func CheckSoftprobePreflight(_ *Config) []SoftprobeDiagnostic {
	return []SoftprobeDiagnostic{{
		Check:        "kernel_btf",
		Status:       SoftprobeDiagnosticError,
		Blocking:     true,
		HardBlocking: true,
		Message:      "Softprobe eBPF data plane requires Linux",
		Hint:         "Run OBI on a supported Linux host (" + runtime.GOOS + "/" + runtime.GOARCH + " detected).",
	}}
}
