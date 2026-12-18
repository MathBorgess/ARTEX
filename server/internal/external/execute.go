package external

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/intercept"
)

// Gate is retained for the original in-memory echo fixture only.
type Gate func(ctx context.Context, taskID int64, target, name string, input []byte) (post func([]byte), allowed bool)

const maxOutput = 16 << 10

func (b *Broker) execute(id int64, accepted call) {
	if b.ctx == nil {
		return
	}
	ctx, cancel := context.WithTimeout(b.ctx, 10*time.Second)
	defer cancel()
	// No current proposal approves an HTTP request. Never inherit an
	// ambient URL in a worker, echo hook or nested tool.
	ctx = intercept.WithExternalRequestLimit(ctx, intercept.ExternalRequestLimit{Target: accepted.Target})
	// A process exit or unavailable store still leaves sweep as the fallback.
	defer func() { _ = recover() }()

	// Each check reloads the exact operator-approved request. Return true
	// only after a positive commit, never just because the callback ran.
	update := func(ctx context.Context, expected string, fn func(task, *ledger, *call)) bool {
		matched := false
		err := b.store.update(ctx, id, func(t task, l *ledger) error {
			l.sweep(t)
			c := l.lookupCall(accepted.ID)
			if c == nil || c.State != expected || c.proposal != accepted.proposal ||
				c.Decision != "approve" || c.Operator == "" || c.Operator != accepted.Operator ||
				c.ControllerID != accepted.ControllerID || c.Epoch != accepted.Epoch ||
				c.Target != accepted.Target || !c.Arguments.valid(c.Tool) || !l.current(t, c) {
				return nil
			}
			matched = true
			if fn != nil {
				fn(t, l, c)
			}
			return nil
		})
		return err == nil && matched && ctx.Err() == nil
	}
	live := func(ctx context.Context) bool { return update(ctx, checking, nil) }
	var attempted atomic.Bool
	var settled bool
	defer func() {
		if settled || !attempted.Load() {
			return
		}
		// A cancelled call, panic or lost acknowledgement may have left
		// a durable start. Only quarantine that exact running call. Never
		// replace a committed receipt, retry the handler or retain an error.
		final, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		update(final, running, func(t task, l *ledger, c *call) {
			l.transition(t, c, unknown, 0)
		})
	}()
	start := func(ctx context.Context) bool {
		return update(ctx, checking, func(t task, l *ledger, c *call) {
			attempted.Store(true) // the commit itself may lose its acknowledgement
			l.transition(t, c, running, 10*time.Second)
		})
	}
	if !live(ctx) {
		return
	}
	input, _ := json.Marshal(accepted.Arguments)
	var message string
	var state string
	if accepted.Tool == probe {
		var post func([]byte)
		var allowed bool
		if b.gate != nil {
			post, allowed = b.gate(ctx, id, accepted.Target, probe, input)
		}
		if !allowed || post == nil {
			state = denied
		} else if start(ctx) {
			message = b.echo(accepted.Arguments.Message)
			if ctx.Err() != nil || message != accepted.Arguments.Message {
				return
			}
			output, _ := json.Marshal(receipt{Untrusted: true, Message: message, SHA256: digest(message)})
			post(output)
			state = succeeded
		}
	} else {
		message, state = b.runWorker(ctx, id, accepted, input, live, start)
	}
	if ctx.Err() != nil {
		return
	}
	switch state {
	case denied:
		update(ctx, checking, func(t task, l *ledger, c *call) { l.transition(t, c, denied, 0) })
	case failed, succeeded:
		// Only known local reads can conclusively fail the output filter
		// without an uncertain external effect.
		if state == failed || message == "" || len(message) > maxOutput || !utf8.ValidString(message) || secret.MatchString(message) {
			if accepted.Tool != knowledge && accepted.Tool != leases && accepted.Tool != probe {
				return
			}
			state, message = failed, "worker result unavailable"
		}
		settled = update(ctx, running, func(t task, l *ledger, c *call) {
			c.Result = &receipt{Untrusted: true, Message: message, SHA256: digest(message)}
			c.EvidenceID = "sha256:" + c.Result.SHA256
			l.transition(t, c, state, 0)
		})
	}
}
