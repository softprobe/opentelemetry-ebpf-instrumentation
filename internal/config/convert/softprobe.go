// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"go.opentelemetry.io/obi/internal/config/schema"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/softprobe"
)

func defaultSoftprobeExtension() *schema.Softprobe {
	excludeErrors := softprobe.DefaultExcludeErrorResponses
	return &schema.Softprobe{
		Enabled:               false,
		RecordRate:            softprobe.DefaultRecordRate,
		ExcludeErrorResponses: &excludeErrors,
		MaxBodyBytes:          softprobe.DefaultMaxBodyBytes,
		FlushTimeout:          schema.Duration(softprobe.DefaultFlushTimeout),
		OutputFormat:          softprobe.DefaultOutputFormat,
		UnknownProtocolPolicy: softprobe.DefaultUnknownProtocolPolicy,
		HTTPStreamIdleTimeout: schema.Duration(softprobe.DefaultHTTPStreamIdleTimeout),
		TLSIntercept: &schema.TLSIntercept{
			Mode:  softprobe.DefaultTLSInterceptMode,
			Ports: []int{softprobe.DefaultTLSInterceptPort},
		},
		PreflightMode: softprobe.DefaultPreflightMode,
		PanicFuse: &schema.PanicFuse{
			Threshold:   softprobe.DefaultPanicFuseThreshold,
			Window:      schema.Duration(softprobe.DefaultPanicFuseWindow),
			Cooldown:    schema.Duration(softprobe.DefaultPanicFuseCooldown),
			ProbeWindow: schema.Duration(softprobe.DefaultPanicFuseProbeWindow),
		},
	}
}

func softprobeExtension(cfg softprobe.Config) *schema.Softprobe {
	cfg = cfg.WithDefaults()
	if cfg.IsDefault() {
		return nil
	}
	excludeErrors := cfg.ExcludeErrorResponses
	return &schema.Softprobe{
		Enabled:               cfg.Enabled,
		AppID:                 cfg.AppID,
		BackendURL:            cfg.BackendURL,
		VectorLogsURL:         cfg.VectorLogsURL,
		IngestionKey:          cfg.IngestionKey,
		Env:                   cfg.Env,
		RecordRate:            cfg.RecordRate,
		ExcludeErrorResponses: &excludeErrors,
		IngressProxyPort:      cfg.IngressProxyPort,
		EgressProxyPort:       cfg.EgressProxyPort,
		MaxBodyBytes:          cfg.MaxBodyBytes,
		RecordTimer:           schema.Duration(cfg.RecordTimer),
		FlushTimeout:          schema.Duration(cfg.FlushTimeout),
		OutputDir:             cfg.OutputDir,
		OutputFormat:          cfg.OutputFormat,
		UnknownProtocolPolicy: cfg.UnknownProtocolPolicy,
		ExcludedPorts:         slices.Clone(cfg.ExcludedPorts),
		HTTPStreamIdleTimeout: schema.Duration(cfg.HTTPStreamIdleTimeout),
		TLSIntercept: &schema.TLSIntercept{
			Mode:             cfg.TLSIntercept.Mode,
			Hosts:            slices.Clone(cfg.TLSIntercept.Hosts),
			Ports:            slices.Clone(cfg.TLSIntercept.Ports),
			PassthroughHosts: slices.Clone(cfg.TLSIntercept.PassthroughHosts),
			CACertFile:       cfg.TLSIntercept.CACertFile,
			CAKeyFile:        cfg.TLSIntercept.CAKeyFile,
		},
		PreflightMode: cfg.PreflightMode,
		PanicFuse: &schema.PanicFuse{
			Threshold:   cfg.PanicFuse.Threshold,
			Window:      schema.Duration(cfg.PanicFuse.Window),
			Cooldown:    schema.Duration(cfg.PanicFuse.Cooldown),
			ProbeWindow: schema.Duration(cfg.PanicFuse.ProbeWindow),
		},
	}
}

func applyV2Softprobe(cfg *obi.Config, src *schema.Softprobe, complete bool) error {
	if src == nil {
		cfg.Softprobe = softprobe.DefaultConfig()
		return nil
	}
	if complete && src.ExcludeErrorResponses == nil {
		return errors.New("softprobe.exclude_error_responses must not be null")
	}

	excludeErrors := softprobe.DefaultExcludeErrorResponses
	if src.ExcludeErrorResponses != nil {
		excludeErrors = *src.ExcludeErrorResponses
	}

	resolved := softprobe.Config{
		Enabled:               src.Enabled,
		AppID:                 src.AppID,
		BackendURL:            src.BackendURL,
		VectorLogsURL:         src.VectorLogsURL,
		IngestionKey:          src.IngestionKey,
		Env:                   src.Env,
		RecordRate:            src.RecordRate,
		ExcludeErrorResponses: excludeErrors,
		IngressProxyPort:      src.IngressProxyPort,
		EgressProxyPort:       src.EgressProxyPort,
		MaxBodyBytes:          src.MaxBodyBytes,
		RecordTimer:           src.RecordTimer.TimeDuration(),
		FlushTimeout:          src.FlushTimeout.TimeDuration(),
		OutputDir:             src.OutputDir,
		OutputFormat:          src.OutputFormat,
		UnknownProtocolPolicy: src.UnknownProtocolPolicy,
		ExcludedPorts:         slices.Clone(src.ExcludedPorts),
		HTTPStreamIdleTimeout: src.HTTPStreamIdleTimeout.TimeDuration(),
		TLSIntercept:          resolveV2TLSIntercept(src.TLSIntercept),
		PreflightMode:         resolveV2PreflightMode(src.PreflightMode),
		PanicFuse:             resolveV2PanicFuse(src.PanicFuse),
	}
	if !complete {
		resolved = resolved.WithDefaults()
		if resolved.RecordRate == 0 && !src.Enabled {
			resolved.RecordRate = softprobe.DefaultRecordRate
		}
	} else if strings.TrimSpace(resolved.IngestionKey) == "" {
		resolved.IngestionKey = strings.TrimSpace(os.Getenv(softprobe.EnvIngestionKey))
	} else {
		resolved.IngestionKey = strings.TrimSpace(resolved.IngestionKey)
	}
	if resolved.HTTPStreamIdleTimeout == 0 {
		resolved.HTTPStreamIdleTimeout = softprobe.DefaultHTTPStreamIdleTimeout
	}
	if softprobe.RecordRateExceedsOne(resolved.RecordRate) {
		slog.Warn("softprobe record_rate clamped to 1.0",
			"configured", resolved.RecordRate,
			"effective", softprobe.DefaultRecordRate)
		resolved.RecordRate = softprobe.DefaultRecordRate
	}
	resolved.OutputFormat = softprobe.NormalizeOutputFormat(resolved.OutputFormat)
	if resolved.OutputFormat == "" {
		resolved.OutputFormat = softprobe.DefaultOutputFormat
	}
	resolved.UnknownProtocolPolicy = strings.ToLower(strings.TrimSpace(resolved.UnknownProtocolPolicy))
	if resolved.UnknownProtocolPolicy == "" {
		resolved.UnknownProtocolPolicy = softprobe.DefaultUnknownProtocolPolicy
	}
	if len(resolved.ExcludedPorts) == 0 {
		resolved.ExcludedPorts = nil
	} else {
		resolved.ExcludedPorts = slices.Clone(resolved.ExcludedPorts)
	}

	if err := resolved.Validate(); err != nil {
		return fmt.Errorf("softprobe: %w", err)
	}
	cfg.Softprobe = resolved
	return nil
}

func resolveV2PreflightMode(raw string) string {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return softprobe.DefaultPreflightMode
	}
	return mode
}

func resolveV2PanicFuse(src *schema.PanicFuse) softprobe.PanicFuseConfig {
	resolved := softprobe.DefaultPanicFuseConfig()
	if src == nil {
		return resolved
	}
	if src.Threshold != 0 {
		resolved.Threshold = src.Threshold
	}
	if src.Window != 0 {
		resolved.Window = src.Window.TimeDuration()
	}
	if src.Cooldown != 0 {
		resolved.Cooldown = src.Cooldown.TimeDuration()
	}
	if src.ProbeWindow != 0 {
		resolved.ProbeWindow = src.ProbeWindow.TimeDuration()
	}
	return resolved
}

func resolveV2TLSIntercept(src *schema.TLSIntercept) softprobe.TLSInterceptConfig {
	resolved := softprobe.DefaultTLSInterceptConfig()
	if src == nil {
		return resolved
	}
	if mode := strings.ToLower(strings.TrimSpace(src.Mode)); mode != "" {
		resolved.Mode = mode
	}
	if len(src.Hosts) > 0 {
		resolved.Hosts = slices.Clone(src.Hosts)
	}
	if len(src.Ports) > 0 {
		resolved.Ports = slices.Clone(src.Ports)
	}
	if len(src.PassthroughHosts) > 0 {
		resolved.PassthroughHosts = slices.Clone(src.PassthroughHosts)
	}
	resolved.CACertFile = strings.TrimSpace(src.CACertFile)
	resolved.CAKeyFile = strings.TrimSpace(src.CAKeyFile)
	return resolved
}
