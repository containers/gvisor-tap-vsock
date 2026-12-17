package e2e

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOutputWithinReturnsOutput(t *testing.T) {
	out, err := OutputWithin(10*time.Second, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "echo", "hello")
	})
	require.NoError(t, err)
	require.Equal(t, "hello\n", string(out))
}

func TestOutputWithinStopsSlowCommand(t *testing.T) {
	start := time.Now()
	_, err := OutputWithin(200*time.Millisecond, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sleep", "30")
	})
	require.Less(t, time.Since(start), 10*time.Second, "the command should be stopped at the timeout")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// A process the command started can keep its output pipe open after the
// command itself is killed; OutputWithin must not wait for it.
func TestOutputWithinDoesNotWaitForChildHoldingOutput(t *testing.T) {
	start := time.Now()
	_, err := OutputWithin(200*time.Millisecond, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sh", "-c", "sleep 30 & wait")
	})
	require.Less(t, time.Since(start), 15*time.Second, "OutputWithin should stop waiting for the pipe")
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestOnceOnSuccessRetriesUntilSuccess(t *testing.T) {
	var once onceOnSuccess
	calls := 0
	fail := errors.New("download failed")

	require.ErrorIs(t, once.Do(func() error { calls++; return fail }), fail)
	require.NoError(t, once.Do(func() error { calls++; return nil }))
	require.NoError(t, once.Do(func() error { calls++; return nil }))
	require.Equal(t, 2, calls, "a failed call is retried; a successful one is not repeated")
}

// A panic, as from a failed Gomega assertion, does not count as success.
func TestOnceOnSuccessRetriesAfterPanic(t *testing.T) {
	var once onceOnSuccess
	require.Panics(t, func() { _ = once.Do(func() error { panic("assertion failed") }) })
	ran := false
	require.NoError(t, once.Do(func() error { ran = true; return nil }))
	require.True(t, ran)
}
