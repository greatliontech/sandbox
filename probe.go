package sandbox

import (
	"context"
	"sync"
)

// probeCache holds once-per-process answers to host probes, keyed
// by what was probed. A probe's outcome is a fact for the process's
// lifetime — an anomaly included: a consumer init that breaches the
// re-exec contract breaches it every time — except that a probe
// ended by the caller's context or a transient OS resource error is
// not remembered. Concurrent callers for the same key share an
// in-flight probe while still respecting their own context deadlines.
type probeCache[T any] struct {
	mu       sync.Mutex
	results  map[string]probeResult[T]
	inflight map[string]*probeCall[T]
}

type probeResult[T any] struct {
	value T
	err   error
}

type probeCall[T any] struct {
	done chan struct{}
	res  probeResult[T]
	ok   bool
}

func (c *probeCache[T]) get(ctx context.Context, key string, probe func(context.Context) (T, error)) (T, error) {
	for {
		if err := ctx.Err(); err != nil {
			var zero T
			return zero, err
		}
		c.mu.Lock()
		if r, ok := c.results[key]; ok {
			c.mu.Unlock()
			return r.value, r.err
		}
		if call, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			select {
			case <-call.done:
				if call.ok {
					return call.res.value, call.res.err
				}
				continue
			case <-ctx.Done():
				var zero T
				return zero, ctx.Err()
			}
		}
		if c.inflight == nil {
			c.inflight = map[string]*probeCall[T]{}
		}
		call := &probeCall[T]{done: make(chan struct{})}
		c.inflight[key] = call
		c.mu.Unlock()

		completed := false
		defer func() {
			if !completed {
				c.mu.Lock()
				delete(c.inflight, key)
				close(call.done)
				c.mu.Unlock()
			}
		}()

		v, err := probe(ctx)
		cancelled := ctx.Err() != nil
		transient := err != nil && isTransientProbeErr(err)

		c.mu.Lock()
		delete(c.inflight, key)
		if !cancelled && !transient {
			call.res = probeResult[T]{value: v, err: err}
			call.ok = true
			if c.results == nil {
				c.results = map[string]probeResult[T]{}
			}
			c.results[key] = call.res
		}
		close(call.done)
		completed = true
		c.mu.Unlock()

		if cancelled {
			var zero T
			return zero, ctx.Err()
		}
		return v, err
	}
}
