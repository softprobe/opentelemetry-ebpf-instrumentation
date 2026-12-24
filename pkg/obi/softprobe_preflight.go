// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package obi // import "go.opentelemetry.io/obi/pkg/obi"

type SoftprobeDiagnosticStatus string

const (
	SoftprobeDiagnosticOK      SoftprobeDiagnosticStatus = "ok"
	SoftprobeDiagnosticWarning SoftprobeDiagnosticStatus = "warning"
	SoftprobeDiagnosticError   SoftprobeDiagnosticStatus = "error"
)

type SoftprobeDiagnostic struct {
	Check    string                    `json:"check"`
	Status   SoftprobeDiagnosticStatus `json:"status"`
	Blocking bool                      `json:"blocking"`
	Message  string                    `json:"message"`
	Hint     string                    `json:"hint,omitempty"`
}
