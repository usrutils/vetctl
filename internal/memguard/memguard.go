// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package memguard stops work that uses more memory than allowed. A scan
// walks directory trees and reads files that the host's users control; no
// input may make it take the host down with it.
package memguard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"time"
)

// ErrLimit is the cancel cause when the limit was exceeded.
var ErrLimit = errors.New("memory limit exceeded")

// LimitError says how much memory was in use when the guard fired.
type LimitError struct {
	Used, Limit uint64
}

func (e *LimitError) Error() string {
	return fmt.Sprintf("vetctl used %s of memory, more than general.memory_limit (%s)", human(e.Used), human(e.Limit))
}

func (e *LimitError) Unwrap() error { return ErrLimit }

// Interval is how often memory use is sampled.
var Interval = 250 * time.Millisecond

// usage reads the memory the Go runtime holds from the OS, minus what it
// has already returned: close to the process's resident memory.
var usage = func() uint64 {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	total, released := s[0].Value.Uint64(), s[1].Value.Uint64()
	if released > total {
		return 0
	}
	return total - released
}

// Watch returns a context that is cancelled with a *LimitError as cause
// once memory use passes limit. It also sets the Go soft memory limit a
// bit below it, so the garbage collector works harder before the guard
// fires. stop ends the watch and restores the previous soft limit. A limit
// of 0 watches nothing.
func Watch(ctx context.Context, limit uint64) (context.Context, func()) {
	if limit == 0 {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	soft := limit / 10 * 8
	if soft > math.MaxInt64 {
		soft = math.MaxInt64
	}
	prev := debug.SetMemoryLimit(int64(soft))
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(Interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				if u := usage(); u > limit {
					cancel(&LimitError{Used: u, Limit: limit})
					// Give back what can be given back while the
					// scan unwinds.
					debug.FreeOSMemory()
					return
				}
			}
		}
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			close(done)
			wg.Wait()
			cancel(nil)
			debug.SetMemoryLimit(prev)
		})
	}
}

// Exceeded returns the *LimitError if ctx was cancelled by the guard.
func Exceeded(ctx context.Context) (*LimitError, bool) {
	var le *LimitError
	if errors.As(context.Cause(ctx), &le) {
		return le, true
	}
	return nil, false
}

func human(b uint64) string {
	const gib, mib = 1 << 30, 1 << 20
	if b >= gib {
		return fmt.Sprintf("%.1f GiB", float64(b)/gib)
	}
	return fmt.Sprintf("%d MiB", b/mib)
}
