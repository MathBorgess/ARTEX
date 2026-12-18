package external

import (
	"context"
	"encoding/json"
	"time"
)

// Gate checks live runtime posture and runs the host's worker hook. A missing
// post hook, a block or modified input always denies this exact proposal.
type Gate func(ctx context.Context, taskID int64, target, name string, input []byte) (post func([]byte), allowed bool)

func (b *Broker) execute(id int64, accepted call) {
	parent := b.ctx
	if parent == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	// A panic, process exit or ambiguous commit leaves checking/running in
	// storage. Recovery only expires or quarantines it. Never re-dispatch.
	defer func() { _ = recover() }()
	var target string
	var armed bool
	update := func(expected string, fn func(task, *ledger, *call)) error {
		return b.store.update(ctx, id, func(t task, l *ledger) error {
			l.sweep(t)
			c := l.lookupCall(accepted.ID)
			if c == nil || c.State != expected || c.proposal != accepted.proposal || c.Decision != "approve" || c.ControllerID != l.ControllerID || c.Tool != probe || !textOK(c.Arguments.Message) {
				return nil
			}
			i := l.lookupIntent(c.IntentID)
			if !l.eligible(t, i) || i.WorkerID != c.WorkerID || c.WorkerID == 0 {
				return nil
			}
			target = i.Target
			fn(t, l, c)
			return nil
		})
	}
	if update(checking, func(task, *ledger, *call) {}) != nil || target == "" {
		return
	}
	input, _ := json.Marshal(accepted.Arguments)
	var post func([]byte)
	var allowed bool
	if b.gate != nil {
		post, allowed = b.gate(ctx, id, target, probe, input)
	}
	err := update(checking, func(t task, l *ledger, c *call) {
		if !allowed || post == nil {
			l.transition(t, c, denied, 0)
			return
		}
		l.transition(t, c, running, 10*time.Second)
		armed = true
	})
	if err != nil || !armed || ctx.Err() != nil {
		return
	}
	// Intentionally no generic tool dispatcher. The only production operation
	// is an in-memory echo of a bounded string, with no I/O or model access.
	message := b.echo(accepted.Arguments.Message)
	if ctx.Err() != nil || message != accepted.Arguments.Message {
		return
	}
	result := receipt{Untrusted: true, Message: message, SHA256: digest(message)}
	output, _ := json.Marshal(result)
	post(output)
	if ctx.Err() != nil {
		return
	}
	_ = update(running, func(t task, l *ledger, c *call) {
		c.Result = &result
		c.EvidenceID = "sha256:" + result.SHA256
		l.transition(t, c, succeeded, 0)
	})
}
