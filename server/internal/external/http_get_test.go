package external

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestHTTPGetBindingFailsClosed(t *testing.T) {
	schema, _ := json.Marshal(HTTPGetSchema())
	row := &db.Tool{Key: HTTPGet, System: true, Kind: "builtin", Enabled: true,
		Agents: []string{"worker"}, Description: HTTPGetDescription, Schema: schema}
	if !HTTPGetBound(row) {
		t.Fatal("exact HTTP GET binding refused")
	}
	for _, edit := range []func(*db.Tool){
		func(r *db.Tool) { r.Enabled = false },
		func(r *db.Tool) { r.Deferred = true },
		func(r *db.Tool) { r.Agents = []string{"planner"} },
		func(r *db.Tool) { r.Description = "changed" },
		func(r *db.Tool) { r.Schema = json.RawMessage(`{"type":"object"}`) },
		func(r *db.Tool) { r.System = false },
		func(r *db.Tool) { r.Kind = "http" },
	} {
		copy := *row
		edit(&copy)
		if HTTPGetBound(&copy) {
			t.Fatal("changed HTTP GET binding accepted")
		}
	}
}

func TestExternalHTTPTransportLossBecomesUnknown(t *testing.T) {
	f, w, _ := setupWorker(t)
	var sends atomic.Int32
	w.HTTPTool = func(context.Context) (actool.CoreTool, error) {
		return actool.Build(actool.Spec{
			Name: HTTPGet, Description: HTTPGetDescription, Schema: HTTPGetSchema(),
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				sends.Add(1)
				return actool.Result{}, errors.New("response body ended early")
			},
		}), nil
	}
	if w.httpTool(t.Context()) == nil {
		t.Fatal("fixture HTTP tool did not resolve")
	}
	seen := false
	for _, tool := range f.tools() {
		seen = seen || tool.Name == HTTPGet
	}
	if !seen {
		t.Fatal("HTTP GET missing from catalog")
	}
	// This offline fixture has no target store. The stub simulates a send
	// failure; the real transport's URL and scope gates are tested separately.
	payload := f.proposal(HTTPGet, `{"url":"/fixture"}`)
	id := field[int64](t, f.post(202, f.work+"/calls", payload), "call_id")
	if sends.Load() != 0 || field[string](t, f.status(), "status") != pending {
		t.Fatal("HTTP GET ran before operator approval")
	}
	f.req(202, "operator", "POST", decision(id), approve)
	var got string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		got = f.status()
		if field[string](t, got, "status") == unknown {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if sends.Load() != 1 || field[string](t, got, "status") != unknown {
		t.Fatalf("lost HTTP receipt status=%s sends=%d audit=%+v", got, sends.Load(), w.Guard.Audit())
	}
	if replay := f.post(202, f.work+"/calls", payload); field[int64](t, replay, "call_id") != id || sends.Load() != 1 || !strings.Contains(replay, `"unknown"`) {
		t.Fatalf("unknown HTTP call was retried: %s", replay)
	}
}
