// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obi // import "go.opentelemetry.io/obi/pkg/obi"

import (
	"strings"

	"go.opentelemetry.io/obi/pkg/softprobe"
)

type SoftprobeDiagnosticStatus string

const (
	SoftprobeDiagnosticOK      SoftprobeDiagnosticStatus = "ok"
	SoftprobeDiagnosticWarning SoftprobeDiagnosticStatus = "warning"
	SoftprobeDiagnosticError   SoftprobeDiagnosticStatus = "error"
)

type SoftprobeDiagnostic struct {
	Check        string                    `json:"check"`
	Status       SoftprobeDiagnosticStatus `json:"status"`
	Blocking     bool                      `json:"blocking"`
	HardBlocking bool                      `json:"hard_blocking"`
	Message      string                    `json:"message"`
	Hint         string                    `json:"hint,omitempty"`
}

func (c *Config) softprobePreflightMode() string {
	if c == nil {
		return softprobe.DefaultPreflightMode
	}
	mode := strings.ToLower(strings.TrimSpace(c.Softprobe.PreflightMode))
	if mode == "" {
		return softprobe.DefaultPreflightMode
	}
	return mode
}

// SoftprobePreflightDiagnosticBlocks reports whether a diagnostic disables the
// Softprobe data plane in the configured preflight mode.
func SoftprobePreflightDiagnosticBlocks(cfg *Config, diag SoftprobeDiagnostic) bool {
	if !diag.Blocking {
		return false
	}
	if cfg.softprobePreflightMode() == softprobe.PreflightModeStrict {
		return true
	}
	return diag.HardBlocking
}

// SoftprobePreflightDecision returns whether any diagnostic disables Softprobe
// (fail-open) or aborts OBI startup when enforce_sys_caps is enabled.
func SoftprobePreflightDecision(cfg *Config, diags []SoftprobeDiagnostic) (disable bool, fatal bool) {
	for _, diag := range diags {
		if !SoftprobePreflightDiagnosticBlocks(cfg, diag) {
			continue
		}
		if cfg != nil && cfg.EnforceSysCaps {
			return false, true
		}
		return true, false
	}
	return false, false
}
