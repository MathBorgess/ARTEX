package external

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

const (
	probe      = "echo"
	pending    = "pending_approval"
	checking   = "checking"
	running    = "running"
	unknown    = "unknown"
	denied     = "denied"
	failed     = "failed"
	succeeded  = "succeeded"
	maxWorkers = 2
	maxCalls   = 128
	maxItems   = 128
)

var (
	errInvalid     = errors.New("invalid request")
	errForbidden   = errors.New("not authorized")
	errConflict    = errors.New("conflict or limit reached")
	errUnavailable = errors.New("broker unavailable")
	handle         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)
)

func newID() int64 {
	var b [8]byte
	rand.Read(b[:])
	return int64(binary.BigEndian.Uint64(b[:])>>12) + 1
}
func digest(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }

type identity struct {
	Harness     string `json:"harness"`
	SessionID   string `json:"session_id"`
	Model       string `json:"model,omitempty"`
	ModelSource string `json:"model_source,omitempty"`
	Version     string `json:"version,omitempty"`
}

type intent struct {
	ID           int64  `json:"intent_id"`
	GraphNodeID  int64  `json:"graph_node_id,omitempty"`
	ControllerID int64  `json:"controller_id"`
	SourceID     int64  `json:"source_id,omitempty"`
	Purpose      string `json:"purpose"`
	Target       string `json:"target"`
	WorkerID     int64  `json:"worker_id,omitempty"`
	SessionID    string `json:"session_id,omitempty"`
	Model        string `json:"model,omitempty"`
	Closed       bool   `json:"closed"`
	CloseKind    string `json:"close_kind,omitempty"`
	CloseReason  string `json:"close_reason,omitempty"`
}

type instruction struct {
	ID     int64  `json:"instruction_id"`
	Cursor int    `json:"cursor"`
	Text   string `json:"text"`
	Acked  bool   `json:"acked"`
}

type proposal struct {
	RequestKey string    `json:"request_key"`
	IntentID   int64     `json:"intent_id"`
	WorkerID   int64     `json:"worker_id"`
	Tool       string    `json:"tool"`
	Arguments  arguments `json:"arguments"`
}

type receipt struct {
	Untrusted bool   `json:"untrusted"`
	Message   string `json:"message"`
	SHA256    string `json:"sha256"`
}

type call struct {
	proposal
	SchemaHash    string    `json:"schema_hash,omitempty"`
	ID            int64     `json:"call_id"`
	ControllerID  int64     `json:"controller_id"`
	Epoch         int64     `json:"lease_epoch,omitempty"`
	TaskUpdatedAt time.Time `json:"task_updated_at,omitzero"`
	Target        string    `json:"target,omitempty"`
	State         string    `json:"status"`
	Expires       time.Time `json:"expires_at"`
	Decision      string    `json:"decision,omitempty"`
	Operator      string    `json:"operator,omitempty"`
	Result        *receipt  `json:"result,omitempty"`
	EvidenceID    string    `json:"evidence_id,omitempty"`
}

type event struct {
	Cursor        int       `json:"cursor"`
	Kind          string    `json:"kind"`
	At            time.Time `json:"at"`
	Operator      string    `json:"operator,omitempty"`
	ControllerID  int64     `json:"controller_id,omitempty"`
	Epoch         int64     `json:"lease_epoch"`
	Harness       string    `json:"harness,omitempty"`
	SessionID     string    `json:"session_id,omitempty"`
	Model         string    `json:"reported_model,omitempty"`
	IntentID      int64     `json:"intent_id,omitempty"`
	WorkerID      int64     `json:"worker_id,omitempty"`
	CallID        int64     `json:"call_id,omitempty"`
	Tool          string    `json:"tool,omitempty"`
	EvidenceID    string    `json:"evidence_id,omitempty"`
	InstructionID int64     `json:"instruction_id,omitempty"`
	Reason        string    `json:"reason,omitempty"`
}

type ledger struct {
	TokenHash    string
	Grant        map[string]bool
	ControllerID int64
	Epoch        int64
	LeaseEnd     time.Time
	Identity     identity
	Intents      []*intent
	Instructions []*instruction
	Calls        []*call
	Events       []event

	// Transaction-local deadline for a checking -> running commit.
	// The durable call gets its own receipt deadline at that transition.
	startBy time.Time
}

func (l *ledger) valid(t task, token string) bool {
	return t.Now.Before(l.LeaseEnd) && token != "" && subtle.ConstantTimeCompare([]byte(l.TokenHash), []byte(digest(token))) == 1
}

func (l *ledger) lookupIntent(id int64) *intent {
	for _, i := range l.Intents {
		if i.ID == id {
			return i
		}
	}
	return nil
}
func (l *ledger) lookupCall(id int64) *call {
	for _, c := range l.Calls {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func (l *ledger) record(t task, kind, actor string, i *intent, c *call, msg int64) {
	e := event{Cursor: len(l.Events) + 1, At: t.Now, Epoch: l.Epoch, Kind: kind, Operator: actor, ControllerID: l.ControllerID, Harness: l.Identity.Harness, SessionID: l.Identity.SessionID, Model: l.Identity.Model, InstructionID: msg}
	if i != nil {
		e.IntentID = i.ID
		e.WorkerID = i.WorkerID
		if i.SessionID != "" {
			e.SessionID = i.SessionID
		}
		if i.Model != "" {
			e.Model = i.Model
		}
	}
	if c != nil {
		e.CallID = c.ID
		e.Tool = c.Tool
		e.EvidenceID = c.EvidenceID
		e.ControllerID = c.ControllerID
	}
	l.Events = append(l.Events, e)
}

func (l *ledger) transition(t task, c *call, state string, ttl time.Duration) {
	if state == running {
		l.startBy = c.Expires
	}
	c.State = state
	c.Expires = t.Now.Add(ttl)
	l.record(t, state, c.Operator, l.lookupIntent(c.IntentID), c, 0)
}

// A binding lock or an activity write may have waited past either worker's
// deadline. A missing sibling receipt also invalidates this start.
func (l *ledger) canCommitStart(now time.Time) bool {
	if !now.Before(l.startBy) || !now.Before(l.LeaseEnd) {
		return false
	}
	for _, c := range l.Calls {
		if c.State == running && !now.Before(c.Expires) {
			return false
		}
	}
	// The task has one mutable worker container and egress proxy. A sandbox
	// command must not overlap another command or MCP/HTTP transport, even
	// when those calls belong to different logical workers.
	for i, a := range l.Calls {
		if a.State != running {
			continue
		}
		for _, b := range l.Calls[i+1:] {
			if b.State == running && sandboxResourceConflict(a.Tool, b.Tool) {
				return false
			}
		}
	}
	return true
}

func (l *ledger) eligible(t task, i *intent) bool {
	return i != nil && !i.Closed && i.ControllerID == l.ControllerID && t.Active && l.Grant[i.Target] && t.Scope[i.Target] && t.Now.Before(l.LeaseEnd) && l.Identity.SessionID != ""
}

// A temporary pause or scope change must not free a slot that could become
// usable again. Only closing the intent releases its assignment.
func (l *ledger) assignedWorkers() []*intent {
	workers := make([]*intent, 0, maxWorkers)
	for _, i := range l.Intents {
		if !i.Closed && i.WorkerID != 0 {
			workers = append(workers, i)
		}
	}
	return workers
}

// A legacy echo proposal without a pinned target and epoch is still readable,
// but cannot be approved under a later or inferred grant.
func (l *ledger) ownsReceipt(c *call) bool {
	return c.ControllerID == l.ControllerID && (c.Epoch == l.Epoch || c.Epoch == 0 && c.Target == "")
}

func (l *ledger) current(t task, c *call) bool {
	// A pause followed by a resume between checks can leave Active true.
	// Require fresh approval after any task edit before starting. Once
	// running, retain the actual receipt subject to the live grant below.
	if c.State != running && !c.TaskUpdatedAt.Equal(t.UpdatedAt) {
		return false
	}
	i := l.lookupIntent(c.IntentID)
	return l.eligible(t, i) && l.TokenHash != "" && c.ControllerID == l.ControllerID &&
		c.Epoch == l.Epoch && c.WorkerID != 0 && c.WorkerID == i.WorkerID &&
		c.Target == i.Target && c.Arguments.scoped(c.Target)
}

// Losing a lease or missing a receipt never makes a running call retryable.
// Sweep lazily on every authorized read/write, including after restart.
func (l *ledger) sweep(t task) {
	l.sweepCalls(t)
	if l.TokenHash != "" && !t.Now.Before(l.LeaseEnd) {
		l.closeLease(t, "lease_expired", "")
	}
}

func (l *ledger) closeLease(t task, kind, actor string) {
	l.TokenHash = ""
	for _, i := range l.Intents {
		i.Closed = true
	}
	l.record(t, kind, actor, nil, nil, 0)
}

func (l *ledger) sweepCalls(t task) {
	for _, c := range l.Calls {
		if c.State != pending && c.State != checking && c.State != running {
			continue
		}
		if t.Now.Before(c.Expires) && l.current(t, c) {
			continue
		}
		state := "expired"
		if c.State == running {
			state = unknown
		}
		l.transition(t, c, state, 0)
	}
	// Another worker may already be approved, even ahead of the missing
	// receipt in ledger order. Fence it before any checking -> running
	// commit, but still collect receipts from handlers that already started.
	if l.hasUnknown() {
		for _, c := range l.Calls {
			if c.State == pending || c.State == checking {
				l.transition(t, c, "expired", 0)
			}
		}
	}
}

func (l *ledger) hasUnknown() bool {
	for _, c := range l.Calls {
		if c.State == unknown {
			return true
		}
	}
	return false
}

func (l *ledger) busy(workerID int64) bool {
	for _, c := range l.Calls {
		if c.WorkerID == workerID && (c.State == pending || c.State == checking || c.State == running) {
			return true
		}
	}
	return false
}

func sandboxResourceTool(name string) bool {
	return name == SandboxExec || name == HTTPGet || strings.HasPrefix(name, "mcp__")
}

func sandboxResourceConflict(a, b string) bool {
	return a == SandboxExec && sandboxResourceTool(b) || b == SandboxExec && sandboxResourceTool(a)
}

func (l *ledger) sandboxResourceBusy(name string) bool {
	for _, c := range l.Calls {
		if (c.State == pending || c.State == checking || c.State == running) && sandboxResourceConflict(name, c.Tool) {
			return true
		}
	}
	return false
}

func (l *ledger) replay(p proposal) (*call, error) {
	for _, c := range l.Calls {
		if c.RequestKey == p.RequestKey {
			if c.proposal != p || !l.ownsReceipt(c) {
				return nil, errConflict
			}
			return c, nil
		}
	}
	return nil, nil
}

func (l *ledger) checkSubmission(t task, p proposal) (*call, error) {
	if !identifier(p.RequestKey) || !p.Arguments.valid(p.Tool) {
		return nil, errInvalid
	}
	if c, err := l.replay(p); c != nil || err != nil {
		return c, err
	}
	i := l.lookupIntent(p.IntentID)
	if !l.eligible(t, i) || i.WorkerID == 0 || i.WorkerID != p.WorkerID || !p.Arguments.scoped(i.Target) {
		return nil, errForbidden
	}
	if l.hasUnknown() || l.busy(p.WorkerID) || l.sandboxResourceBusy(p.Tool) || len(l.Calls) >= maxCalls {
		return nil, errConflict
	}
	return nil, nil
}

func (l *ledger) submit(t task, p proposal, target string) (*call, error) {
	if c, err := l.checkSubmission(t, p); c != nil || err != nil {
		return c, err
	}
	if target == "" || l.lookupIntent(p.IntentID).Target != target {
		return nil, errForbidden
	}
	c := &call{proposal: p, ID: newID(), ControllerID: l.ControllerID, Epoch: l.Epoch, TaskUpdatedAt: t.UpdatedAt, Target: target}
	l.Calls = append(l.Calls, c)
	l.transition(t, c, pending, 5*time.Minute)
	return c, nil
}

// The synthetic tool is for non-sensitive fixtures only. Never retain a
// recognized credential in a message, identifier, audit event or error.
var secret = regexp.MustCompile(`(?i)(artex_ext_|bearer[[:space:]]|authorization|cookie[:=]|password|api[_-]?key|token[[:space:]]*[:=]|secret|sk-[a-z0-9_-]{12,}|eyj[a-z0-9_-]+\.|://[^/[:space:]]+@)`)

func textOK(s string) bool {
	return !secret.MatchString(s) && strings.TrimSpace(s) != "" && len(s) <= 1024 && !strings.ContainsRune(s, 0)
}

func identifier(s string) bool { return handle.MatchString(s) && !secret.MatchString(s) }
