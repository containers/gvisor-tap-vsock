package e2e

import (
	"context"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

// outputWaitDelay is how long OutputWithin waits for the output pipe to close
// after the command is stopped.
const outputWaitDelay = 5 * time.Second

// OutputWithin runs the command that build creates and returns its standard
// output, like exec.Cmd.Output, but stops it once timeout has passed: build
// must create the command with exec.CommandContext and the context it is
// given. A test workload that stalls (a guest that stops answering, for
// example) then fails its spec instead of blocking until the suite times out.
func OutputWithin(timeout time.Duration, build func(ctx context.Context) *exec.Cmd) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := build(ctx)
	// A process the command started can keep the output pipe open after the
	// command is killed; stop waiting for it after a short delay.
	cmd.WaitDelay = outputWaitDelay
	out, err := cmd.Output()
	if err != nil && ctx.Err() != nil {
		return out, fmt.Errorf("%s did not finish within %s: %w", cmd.Path, timeout, ctx.Err())
	}
	return out, err
}

// onceOnSuccess runs a function until it succeeds once, unlike sync.Once,
// which also remembers a call that failed or panicked.
type onceOnSuccess struct {
	mu   sync.Mutex
	done bool
}

// Do runs fn unless an earlier call succeeded, and returns fn's error. Calls
// are serialized; a call that panics does not count as a success.
func (o *onceOnSuccess) Do(fn func() error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.done {
		return nil
	}
	if err := fn(); err != nil {
		return err
	}
	o.done = true
	return nil
}
