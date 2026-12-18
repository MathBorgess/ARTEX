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
	probe     = "echo"
	pending   = "pending_approval"
	checking  = "checking"
	running   = "running"
	unknown   = "unknown"
	denied    = "denied"
	failed    = "failed"
	succeeded = "succeeded"
	// The first iteration intentionally admits a single serial worker.
	maxCalls = 128
	maxItems = 128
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
	ID           int64     `json:"call_id"`
	ControllerID int64     `json:"controller_id"`
	Epoch        int64     `json:"lease_epoch,omitempty"`
	Target       string    `json:"target,omitempty"`
	State        string    `json:"status"`
	Expires      time.Time `json:"expires_at"`
	Decision     string    `json:"decision,omitempty"`
	Operator     string    `json:"operator,omitempty"`
	Result       *receipt  `json:"result,omitempty"`
	EvidenceID   string    `json:"evidence_id,omitempty"`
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
	c.State = state
	c.Expires = t.Now.Add(ttl)
	l.record(t, state, c.Operator, l.lookupIntent(c.IntentID), c, 0)
}

func (l *ledger) eligible(t task, i *intent) bool {
	return i != nil && !i.Closed && i.ControllerID == l.ControllerID && t.Active && l.Grant[i.Target] && t.Scope[i.Target] && t.Now.Before(l.LeaseEnd) && l.Identity.SessionID != ""
}

// A legacy echo proposal without a pinned target and epoch is still readable,
// but cannot be approved under a later or inferred grant.
func (l *ledger) current(t task, c *call) bool {
	i := l.lookupIntent(c.IntentID)
	return l.eligible(t, i) && l.TokenHash != "" && c.ControllerID == l.ControllerID &&
		c.Epoch == l.Epoch && c.WorkerID != 0 && c.WorkerID == i.WorkerID &&
		c.Target == i.Target && c.Arguments.scoped(c.Target)
}

// Losing a lease or missing a receipt never makes a running call retryable.
// Sweep lazily on every authorized read/write, including after restart.
func (l *ledger) sweep(t task) {
	for _, c := range l.Calls {
		if c.State != pending && c.State != checking && c.State != running {
			continue
		}
		if t.Now.Before(c.Expires) && l.current(t, c) {
			continue
		}
		// Pause blocks dispatch without consuming a pending operator decision.
		// A read during the pause must not change what a later resume sees.
		if c.State == pending && t.Paused && t.Now.Before(c.Expires) {
			resumed := t
			resumed.Active = true
			if l.current(resumed, c) {
				continue
			}
		}
		state := "expired"
		if c.State == running {
			state = unknown
		}
		l.transition(t, c, state, 0)
	}
}

func (l *ledger) busy() bool {
	for _, c := range l.Calls {
		switch c.State {
		case pending, checking, running, unknown:
			return true
		}
	}
	return false
}

func (l *ledger) checkSubmission(t task, p proposal) (*call, error) {
	if !identifier(p.RequestKey) || !p.Arguments.valid(p.Tool) {
		return nil, errInvalid
	}
	for _, c := range l.Calls {
		if c.RequestKey == p.RequestKey {
			if c.proposal != p || c.ControllerID != l.ControllerID {
				return nil, errConflict
			}
			return c, nil
		}
	}
	i := l.lookupIntent(p.IntentID)
	if !l.eligible(t, i) || i.WorkerID == 0 || i.WorkerID != p.WorkerID || !p.Arguments.scoped(i.Target) {
		return nil, errForbidden
	}
	if l.busy() || len(l.Calls) >= maxCalls {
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
	c := &call{proposal: p, ID: newID(), ControllerID: l.ControllerID, Epoch: l.Epoch, Target: target}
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
