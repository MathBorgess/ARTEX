package external

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const Prefix = "artex_ext_"

type Broker struct {
	store store
	ctx   context.Context
	gate  Gate
	// LoadWorker is called outside the task-row transaction. Without a
	// runtime loader only the legacy, synthetic operation is available.
	LoadWorker func(context.Context, int64, string) *Worker
	// Test seam for a crash between the durable start and receipt.
	echo func(string) string
}

func New(ctx context.Context, db *sql.DB, gate Gate) *Broker {
	return &Broker{store: postgres{db}, ctx: ctx, gate: gate, echo: func(s string) string { return s }}
}

const base = "/api/external/tasks/{task_id}"
const worker = base + "/workers/{worker_id}"
const panel = "/api/tasks/{task_id}/external"

// Register keeps all HTTP routes behind the host's permission registry.
// operator is empty for a controller; the two credentials are never interchangeable.
func (b *Broker) Register(register func(pattern string, operator bool, h func(http.ResponseWriter, *http.Request, string))) {
	for pattern, op := range map[string]string{
		"POST " + panel + "/credentials":                          "issue",
		"DELETE " + panel + "/credentials":                        "revoke",
		"POST " + panel + "/instructions":                         "enqueue",
		"GET " + panel + "/state":                                 "state",
		"GET " + panel + "/activity":                              "activity",
		"POST " + panel + "/calls/{call_id}/decision":             "decision",
		"POST " + base + "/controllers":                           "attach",
		"POST " + base + "/controllers/{controller_id}/heartbeat": "heartbeat",
		"POST " + base + "/controllers/{controller_id}/detach":    "detach",
		"GET " + base + "/state":                                  "state",
		"POST " + base + "/intents":                               "intent",
		"POST " + base + "/intents/{intent_id}/transition":        "transition",
		"POST " + base + "/workers":                               "open",
		"POST " + worker + "/close":                               "close",
		"GET " + worker + "/tools":                                "tools",
		"POST " + worker + "/calls":                               "submit",
		"POST " + worker + "/calls/echo":                          "echo",
		"GET " + worker + "/calls/status":                         "status",
		"POST " + worker + "/calls/{call_id}/cancel":              "cancel",
		"GET " + base + "/instructions":                           "poll",
		"POST " + base + "/instructions/{instruction_id}/ack":     "ack",
		"GET " + base + "/activity":                               "activity",
	} {
		operator := strings.Contains(pattern, panel)
		register(pattern, operator, func(w http.ResponseWriter, r *http.Request, actor string) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if operator != (actor != "") {
				fail(w, errForbidden)
				return
			}
			b.serve(w, r, actor, op)
		})
	}
}

func fail(w http.ResponseWriter, err error) {
	status := 503
	switch err {
	case errInvalid:
		status = 400
	case errForbidden:
		status = 403
	case errConflict:
		status = 409
	default:
		err = errUnavailable
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func numeric(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != s {
		return 0
	}
	return n
}

type lease struct {
	ControllerID int64 `json:"controller_id"`
	Epoch        int64 `json:"lease_epoch"`
}

// Decode one bounded object and refuse duplicate or case-aliased keys.
// Only arguments may be nested, and its fields must be scalars.
func decode(r *http.Request, dst any) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		q := r.URL.Query()
		if len(q["controller_id"]) != 1 || len(q["lease_epoch"]) != 1 {
			return errInvalid
		}
		l := dst.(*lease)
		l.ControllerID = numeric(q.Get("controller_id"))
		l.Epoch = numeric(q.Get("lease_epoch"))
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16385))
	if err != nil || len(raw) > 16384 || !utf8.Valid(raw) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if !uniqueObject(d, 0) {
		return errInvalid
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return errInvalid
	}
	return nil
}

func uniqueObject(d *json.Decoder, depth int) bool {
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') || depth > 12 {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		folded := strings.ToLower(name)
		if err != nil || !ok || (depth == 0 && name != folded) || seen[folded] {
			return false
		}
		seen[folded] = true
		if depth == 0 && name == "arguments" {
			if !uniqueObject(d, depth+1) {
				return false
			}
			continue
		}
		if depth > 0 {
			if !uniqueValue(d, depth+1) {
				return false
			}
			continue
		}
		v, err := d.Token()
		if _, nested := v.(json.Delim); err != nil || nested || v == nil {
			return false
		}
	}
	tok, err = d.Token()
	return err == nil && tok == json.Delim('}')
}

func uniqueValue(d *json.Decoder, depth int) bool {
	if depth > 12 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			name, ok := k.(string)
			if err != nil || !ok || seen[strings.ToLower(name)] {
				return false
			}
			seen[strings.ToLower(name)] = true
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	case nil:
		return true
	default:
		_, nested := tok.(json.Delim)
		return !nested
	}
}

type object = map[string]any

func (b *Broker) serve(w http.ResponseWriter, r *http.Request, actor, op string) {
	id := numeric(r.PathValue("task_id"))
	if id == 0 {
		fail(w, errInvalid)
		return
	}
	// Read the complete bounded body before acquiring any PostgreSQL lock.
	var body []byte
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, 16385))
		if err != nil || len(body) > 16384 {
			fail(w, errInvalid)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	token := ""
	var auth lease
	if actor == "" {
		if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "+Prefix) {
			fail(w, errForbidden)
			return
		}
		token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if op != "attach" {
			if r.Method == http.MethodPost {
				if json.Unmarshal(body, &auth) != nil {
					fail(w, errInvalid)
					return
				}
				if v := r.PathValue("controller_id"); v != "" {
					auth.ControllerID = numeric(v)
				}
			} else if decode(r, &auth) != nil {
				fail(w, errInvalid)
				return
			}
		}
	}
	var out any
	authorized := func(t task, l *ledger) bool {
		return actor != "" || l.valid(t, token) && (op == "attach" || auth.ControllerID == l.ControllerID && auth.Epoch == l.Epoch && l.Identity.SessionID != "")
	}
	// Both sides of catalog discovery must commit any expirations or
	// unknown effects even if the requested operation is refused.
	update := func(fn func(task, *ledger) error) error {
		var rejected error
		err := b.store.update(r.Context(), id, func(t task, l *ledger) error {
			if !authorized(t, l) {
				return errForbidden
			}
			before := len(l.Events)
			l.sweep(t)
			swept := len(l.Events) > before
			if err := fn(t, l); err != nil {
				if !swept {
					return err
				}
				rejected = err
			}
			return nil
		})
		if err != nil {
			return err
		}
		return rejected
	}
	err := update(func(t task, l *ledger) error {
		var err error
		out, err = l.handle(t, r, actor, op)
		return err
	})
	if err != nil {
		fail(w, err)
		return
	}
	if check, ok := out.(catalogCheck); ok {
		// Resolve only after authenticating the session. A replay has
		// already returned its durable receipt and skips live discovery.
		tools, omitted, omittedNames := b.catalog(r.Context(), id, check.IntentID, check.target)
		err = update(func(t task, l *ledger) error {
			// An identical submission may have won while discovery was
			// outside the transaction. Its receipt survives a catalog change.
			if op != "tools" {
				if c, err := l.replay(check.proposal); c != nil || err != nil {
					out = c
					return err
				}
			}
			i := l.lookupIntent(check.IntentID)
			if !l.eligible(t, i) || !t.UpdatedAt.Equal(check.updatedAt) || i.Target != check.target || i.WorkerID != check.WorkerID || i.WorkerID == 0 {
				return errForbidden
			}
			if op == "tools" {
				out = object{"tools": tools, "omitted_count": omitted, "truncated": omitted > 0}
				if omitted > 0 {
					out.(object)["omitted_names"] = omittedNames
				}
				return nil
			}
			idx := slices.IndexFunc(tools, func(s toolSpec) bool { return s.Name == check.Tool })
			if idx < 0 {
				return errForbidden
			}
			if validateToolInput(tools[idx].Schema, []byte(check.Arguments.Raw)) != nil ||
				check.Tool == SandboxExec && sandboxExecInputInvalid([]byte(check.Arguments.Raw)) {
				return errInvalid
			}
			var err error
			out, err = l.submit(t, check.proposal, check.target)
			if err == nil {
				encoded, encodeErr := json.Marshal(tools[idx].Schema)
				if encodeErr != nil {
					return errInvalid
				}
				out.(*call).SchemaHash = digest(string(encoded))
			}
			return err
		})
		if err != nil {
			fail(w, err)
			return
		}
	}
	approved := op == "decision" && out.(*call).State == checking
	if approved {
		go b.execute(id, *out.(*call))
	}
	if op == "state" && actor == "" {
		compactControllerState(out.(object))
	}
	if op == "submit" || op == "echo" || approved {
		w.WriteHeader(http.StatusAccepted)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// Keep the common state response compatible. Large reference results can
// otherwise push it past the MCP facade's 512 KiB limit. Preserve IDs and
// evidence for lookup by /calls/status. Only edit the response projection.
func compactControllerState(state object) {
	raw, err := json.Marshal(state)
	if err != nil || len(raw) < 512<<10 {
		return
	}
	calls := state["calls"].([]*call)
	compact := make([]call, len(calls))
	for i, c := range calls {
		compact[i] = *c
		compact[i].Result = nil
	}
	state["calls"] = compact
	state["results_omitted"] = true
}

type catalogCheck struct {
	proposal
	target    string
	updatedAt time.Time
}

func (l *ledger) handle(t task, r *http.Request, actor, op string) (any, error) {
	path := func(k string) int64 { return numeric(r.PathValue(k)) }
	q := r.URL.Query()
	controller := func() object {
		return object{"controller_id": l.ControllerID, "lease_epoch": l.Epoch, "expires_at": l.LeaseEnd, "controller": l.Identity}
	}
	switch op {
	case "issue", "revoke", "detach":
		if op == "detach" {
			var a struct {
				Epoch int64 `json:"lease_epoch"`
			}
			if decode(r, &a) != nil {
				return nil, errInvalid
			}
		}
		if op == "issue" && (!t.Active || len(t.Scope) == 0 || l.Epoch >= maxItems) {
			return nil, errConflict
		}
		if l.TokenHash != "" {
			l.LeaseEnd = t.Now
			l.sweepCalls(t)
			l.closeLease(t, "revoked", actor)
		}
		if op != "issue" {
			return object{"revoked": true}, nil
		}
		token := Prefix + rand.Text() + rand.Text()
		l.TokenHash = digest(token)
		l.Grant = maps.Clone(t.Scope)
		l.ControllerID = newID()
		l.Epoch++
		l.Identity = identity{}
		l.LeaseEnd = t.Now.Add(time.Hour)
		l.record(t, "issued", actor, nil, nil, 0)
		return object{"token": token, "expires_at": l.LeaseEnd}, nil
	case "attach":
		var a identity
		if decode(r, &a) != nil || !identifier(a.Harness) || !identifier(a.SessionID) || !optionalID(a.Model) || !optionalID(a.Version) || !optionalID(a.ModelSource) {
			return nil, errInvalid
		}
		if l.Identity.SessionID != "" && l.Identity != a {
			return nil, errConflict
		}
		if l.Identity.SessionID == "" {
			l.Identity = a
			l.record(t, "attached", "", nil, nil, 0)
		}
		return controller(), nil
	case "heartbeat":
		var a struct {
			Epoch int64 `json:"lease_epoch"`
		}
		if decode(r, &a) != nil {
			return nil, errInvalid
		}
		return controller(), nil
	case "state":
		result := controller()
		result["active"] = t.Active
		scope := maps.Clone(t.Scope)
		maps.DeleteFunc(scope, func(v string, _ bool) bool { return !l.Grant[v] })
		result["scope"] = slices.Sorted(maps.Keys(scope))
		valid := l.TokenHash != "" && t.Now.Before(l.LeaseEnd)
		result["lease_valid"] = valid
		result["call_limit"] = maxCalls
		result["calls_remaining"] = maxCalls - len(l.Calls)
		result["intents"] = l.Intents
		blocked := l.hasUnknown()
		remaining := 0
		if valid && l.Identity.SessionID != "" && t.Active && len(scope) > 0 && !blocked {
			remaining = max(0, maxWorkers-len(l.assignedWorkers()))
		}
		result["worker_limit"] = maxWorkers
		result["workers_remaining"] = remaining
		result["reconciliation_required"] = blocked
		result["calls"] = l.Calls
		if actor != "" {
			result["instructions"] = l.Instructions
		} else {
			// A controller can ask for bounded pages; a large task must never
			// lose its state endpoint because one JSON snapshot exceeds MCP's
			// response limit. Operator state remains complete for the panel.
			limit := 8
			if raw := q.Get("limit"); raw != "" {
				var err error
				limit, err = strconv.Atoi(raw)
				if err != nil || limit < 1 || limit > 8 || len(q["limit"]) != 1 {
					return nil, errInvalid
				}
			}
			intentCursor, callCursor := 0, 0
			for _, entry := range []struct {
				name string
				to   *int
				max  int
			}{{"intent_cursor", &intentCursor, len(l.Intents)}, {"call_cursor", &callCursor, len(l.Calls)}} {
				if raw := q.Get(entry.name); raw != "" {
					var err error
					*entry.to, err = strconv.Atoi(raw)
					if err != nil || *entry.to < 0 || *entry.to > entry.max || len(q[entry.name]) != 1 {
						return nil, errInvalid
					}
				}
			}
			intentEnd := min(intentCursor+limit, len(l.Intents))
			callEnd := min(callCursor+limit, len(l.Calls))
			result["intents"] = l.Intents[intentCursor:intentEnd]
			result["calls"] = l.Calls[callCursor:callEnd]
			result["intents_total"] = len(l.Intents)
			result["calls_total"] = len(l.Calls)
			if intentEnd < len(l.Intents) {
				result["next_intent_cursor"] = intentEnd
			}
			if callEnd < len(l.Calls) {
				result["next_call_cursor"] = callEnd
			}
		}
		return result, nil
	case "intent":
		var a struct {
			lease
			Purpose string `json:"purpose"`
			Target  string `json:"target"`
			Session string `json:"session_id"`
			Source  int64  `json:"source_id"`
		}
		if decode(r, &a) != nil || !identifier(a.Session) || !textOK(a.Purpose) || a.Source < 0 {
			return nil, errInvalid
		}
		if !t.Active || !l.Grant[a.Target] || !t.Scope[a.Target] {
			return nil, errForbidden
		}
		if a.Source > 0 {
			source := l.lookupIntent(a.Source)
			if source == nil || source.ControllerID != l.ControllerID {
				return nil, errForbidden
			}
		}
		if len(l.Intents) >= maxItems {
			return nil, errConflict
		}
		i := &intent{ID: newID(), ControllerID: l.ControllerID, SessionID: a.Session, Target: a.Target, Purpose: a.Purpose, SourceID: a.Source}
		l.Intents = append(l.Intents, i)
		l.record(t, "intent_created", "", i, nil, 0)
		return i, nil
	case "open":
		var a struct {
			lease
			ID      int64  `json:"intent_id"`
			Session string `json:"session_id"`
			Model   string `json:"model"`
		}
		if decode(r, &a) != nil || !optionalID(a.Model) {
			return nil, errInvalid
		}
		i := l.lookupIntent(a.ID)
		if !l.eligible(t, i) || i.SessionID != a.Session {
			return nil, errForbidden
		}
		if i.WorkerID != 0 {
			if i.Model != a.Model {
				return nil, errConflict
			}
			return i, nil
		}
		workers := l.assignedWorkers()
		if len(workers) >= maxWorkers || l.hasUnknown() {
			return nil, errConflict
		}
		for _, other := range workers {
			if other.SessionID == i.SessionID {
				return nil, errConflict
			}
		}
		i.WorkerID = newID()
		i.Model = a.Model
		l.record(t, "worker_opened", "", i, nil, 0)
		return i, nil
	case "tools":
		i := l.lookupIntent(numeric(q.Get("intent_id")))
		if len(q["intent_id"]) != 1 || !l.eligible(t, i) || i.WorkerID == 0 || i.WorkerID != path("worker_id") {
			return nil, errForbidden
		}
		return catalogCheck{proposal{IntentID: i.ID, WorkerID: i.WorkerID}, i.Target, t.UpdatedAt}, nil
	case "submit", "echo":
		var a struct {
			lease
			proposal
		}
		if decode(r, &a) != nil || a.WorkerID != 0 || op == "echo" && a.Tool != probe {
			return nil, errInvalid
		}
		a.WorkerID = path("worker_id")
		if c, err := l.checkSubmission(t, a.proposal); c != nil || err != nil {
			return c, err
		}
		return catalogCheck{a.proposal, l.lookupIntent(a.IntentID).Target, t.UpdatedAt}, nil
	case "status":
		id, key := numeric(q.Get("call_id")), q.Get("request_key")
		if len(q["intent_id"]) != 1 || len(q["call_id"])+len(q["request_key"]) != 1 || (id == 0) == (key == "") {
			return nil, errInvalid
		}
		for _, c := range l.Calls {
			if l.ownsReceipt(c) && c.WorkerID == path("worker_id") && c.IntentID == numeric(q.Get("intent_id")) && (c.ID == id || c.RequestKey == key) {
				return c, nil
			}
		}
		return nil, errForbidden
	case "decision":
		var a struct {
			Decision string `json:"decision"`
		}
		if decode(r, &a) != nil || (a.Decision != "approve" && a.Decision != "deny") {
			return nil, errInvalid
		}
		c := l.lookupCall(path("call_id"))
		if c == nil || c.State != pending {
			return nil, errConflict
		}
		c.Decision = a.Decision
		c.Operator = actor
		if a.Decision == "deny" {
			l.transition(t, c, denied, 0)
		} else {
			l.transition(t, c, checking, 15*time.Second)
		}
		return c, nil
	case "cancel", "transition", "close":
		var a struct {
			lease
			ID     int64  `json:"intent_id"`
			Action string `json:"action"`
			Reason string `json:"reason"`
		}
		if decode(r, &a) != nil || !textOK(a.Reason) {
			return nil, errInvalid
		}
		if op == "transition" {
			a.ID = path("intent_id")
			if a.Action != "complete" && a.Action != "cancel" {
				return nil, errInvalid
			}
		}
		i := l.lookupIntent(a.ID)
		if i == nil || i.ControllerID != l.ControllerID || (op != "transition" && (i.WorkerID == 0 || i.WorkerID != path("worker_id"))) {
			return nil, errForbidden
		}
		if op == "cancel" {
			c := l.lookupCall(path("call_id"))
			if c == nil || c.IntentID != i.ID || c.WorkerID != i.WorkerID || !l.current(t, c) || c.State != pending && c.State != checking {
				return nil, errConflict
			}
			l.transition(t, c, "cancelled", 0)
			return c, nil
		}
		kind := "worker_closed"
		if op == "transition" {
			kind = "intent_" + a.Action + "d"
			if a.Action == "cancel" {
				kind = "intent_cancelled"
			}
		}
		if i.Closed {
			if i.CloseKind != kind || i.CloseReason != a.Reason {
				return nil, errConflict
			}
			return i, nil
		}
		if i.WorkerID != 0 && (l.busy(i.WorkerID) || l.hasUnknown()) {
			return nil, errConflict
		}
		i.Closed = true
		i.CloseKind, i.CloseReason = kind, a.Reason
		l.record(t, kind, "", i, nil, 0)
		l.Events[len(l.Events)-1].Reason = a.Reason
		return i, nil
	case "enqueue":
		var a struct {
			Text string `json:"text"`
		}
		if decode(r, &a) != nil || !textOK(a.Text) {
			return nil, errInvalid
		}
		if len(l.Instructions) >= maxItems {
			return nil, errConflict
		}
		m := &instruction{ID: newID(), Text: a.Text, Cursor: len(l.Instructions) + 1}
		l.Instructions = append(l.Instructions, m)
		l.record(t, "enqueued", actor, nil, nil, m.ID)
		return m, nil
	case "ack":
		var a lease
		if decode(r, &a) != nil {
			return nil, errInvalid
		}
		for _, m := range l.Instructions {
			if m.ID == path("instruction_id") {
				if !m.Acked {
					m.Acked = true
					l.record(t, "acked", "", nil, nil, m.ID)
				}
				return m, nil
			}
		}
		return nil, errForbidden
	case "activity", "poll":
		cursor, limit := int(numeric(q.Get("cursor"))), int(numeric(q.Get("limit")))
		if q.Has("cursor") && cursor == 0 && q.Get("cursor") != "0" || q.Has("limit") && (limit == 0 || limit > 100) {
			return nil, errInvalid
		}
		if limit == 0 {
			limit = 25
		}
		if op == "activity" {
			if cursor > len(l.Events) {
				return nil, errInvalid
			}
			end := min(len(l.Events), cursor+limit)
			return object{"events": l.Events[cursor:end], "next_cursor": end}, nil
		}
		items := []*instruction{}
		for _, m := range l.Instructions {
			if m.Cursor > cursor && !m.Acked {
				items = append(items, m)
				cursor = m.Cursor
				if len(items) == limit {
					break
				}
			}
		}
		return object{"instructions": items, "next_cursor": cursor, "untrusted": true}, nil
	}
	return nil, errors.New("unknown operation")
}
func optionalID(s string) bool { return s == "" || identifier(s) }
