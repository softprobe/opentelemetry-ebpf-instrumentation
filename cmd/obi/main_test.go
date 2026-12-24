// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWithRecordTimerZeroFollowsParent(t *testing.T) {
	parent, cancelParent := context.WithCancel(context.Background())
	ctx, cancel := withRecordTimer(parent, 0)
	defer cancel()

	select {
	case <-ctx.Done():
		t.Fatal("timer context canceled before parent")
	default:
	}

	cancelParent()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("timer context did not follow parent cancellation")
	}
}

func TestWithRecordTimerExpiresAfterDuration(t *testing.T) {
	ctx, cancel := withRecordTimer(context.Background(), 20*time.Millisecond)
	defer cancel()

	select {
	case <-ctx.Done():
		require.ErrorIs(t, ctx.Err(), context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Fatal("timer context did not expire")
	}
}
