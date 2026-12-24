// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package convert // import "go.opentelemetry.io/obi/internal/config/convert"

import (
	"errors"
	"fmt"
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
