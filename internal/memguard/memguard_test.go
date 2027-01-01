// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package memguard

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func fakeUsage(t *testing.T, v *atomic.Uint64) {
	t.Helper()
	old, oldInterval := usage, Interval
	usage = v.Load
	Interval = 5 * time.Millisecond
	t.Cleanup(func() { usage, Interval = old, oldInterval })
}

func TestWatchCancelsOverLimit(t *testing.T) {
	var used atomic.Uint64
	used.Store(100 << 20)
	fakeUsage(t, &used)
	ctx, stop := Watch(context.Background(), 1<<30)
	defer stop()
	time.Sleep(30 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("cancelled below the limit")
	}
	used.Store(3 << 30)
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("not cancelled over the limit")
	}
	le, ok := Exceeded(ctx)
	if !ok || le.Used != 3<<30 || le.Limit != 1<<30 || !errors.Is(le, ErrLimit) {
		t.Fatalf("cause = %v", context.Cause(ctx))
	}
	if le.Error() != "vetctl used 3.0 GiB of memory, more than general.memory_limit (1.0 GiB)" {
		t.Fatalf("message = %q", le.Error())
	}
}

func TestWatchStopAndZero(t *testing.T) {
	var used atomic.Uint64
	fakeUsage(t, &used)
	ctx, stop := Watch(context.Background(), 1<<30)
	stop()
	stop() // idempotent
	if _, ok := Exceeded(ctx); ok {
		t.Fatal("a stopped watch must not report the limit")
	}
	used.Store(8 << 30)
	ctx, stop = Watch(context.Background(), 0)
	defer stop()
	time.Sleep(20 * time.Millisecond)
	if ctx.Err() != nil {
		t.Fatal("limit 0 must not watch")
	}
}
