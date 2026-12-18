package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic/rewrite"
	"github.com/google/uuid"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestPinUpstreamTaskAttributesPinnedRoute(t *testing.T) {
	tr := &Traffic{}
	tr.pinLegOnce.Do(func() { tr.pinLegAddr = "127.0.0.1:1" })
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43189}
	tr.conns.Store(connKey(local.String()), "connection-id")

	release, err := tr.PinUpstream(context.Background(), local, "42",
		func(context.Context, string, string, DialFunc) (net.Conn, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	raw, ok := tr.pinned.Load(connKey(local.String()))
	if !ok {
		t.Fatal("pinned route was not registered")
	}
	if got := raw.(*upstreamRoute).taskID; got != "42" {
		t.Fatalf("pinned route task id = %q, want 42", got)
	}
}

func TestExternalRequestPin(t *testing.T) {
	tr := &Traffic{snaps: newSnapTable()}
	tr.pinLegOnce.Do(func() { tr.pinLegAddr = "127.0.0.1:1" })
	local := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43189}
	client := &mproxy.ClientConn{Id: uuid.New()}
	tr.conns.Store(connKey(local.String()), client.Id)
	dial := func(context.Context, string, string, DialFunc) (net.Conn, error) {
		t.Fatal("fixture must not dial")
		return nil, nil
	}
	const path = "/a%2Fb?x=1"
	limit := intercept.ExternalRequestLimit{Target: "lab.invalid", URL: "http://lab.invalid" + path}
	ctx := intercept.WithExternalRequestLimit(t.Context(), limit)
	reported := 0
	report := func(error) { reported++ }
	for _, denied := range []context.Context{
		ctx, WithFingerprintPin(ctx, report),
		WithFingerprintPin(intercept.WithExternalRequestLimit(ctx, intercept.ExternalRequestLimit{}), report, report),
	} {
		if _, err := tr.PinUpstream(denied, local, "7", dial); err == nil {
			t.Fatal("ordinary pin, unapproved URL or missing failure channel accepted")
		}
	}
	release, err := tr.PinUpstream(WithFingerprintPin(ctx, report, report), local, "7", dial)
	if err != nil {
		t.Fatal(err)
	}
	// Close before proxy admission. Previously buffered bytes must never
	// obtain a fresh, mutable route when their address pin is gone.
	release()
	req := &http.Request{RemoteAddr: local.String()}
	if ok, err := tr.admit(nil, req); err != nil || !ok {
		t.Fatal("missing connection", err)
	}
	pin, err := tr.route(req)
	if err != nil || pin.leg == nil || pin.taskID != "7" || !pin.bypassRewrites || !pin.verifyTargetTLS {
		t.Fatal("lost immutable route", err)
	}
	s := &sink{t: tr}
	flow := func(host, method, uri string) *mproxy.Flow {
		f := newFlow(host, method, uri, nil, nil)
		f.Id, f.Response = uuid.New(), nil
		f.ConnContext = &mproxy.ConnContext{ClientConn: client}
		s.Requestheaders(f)
		return f
	}
	for _, f := range []*mproxy.Flow{
		flow("lab.invalid", "POST", path), flow("lab.invalid", "GET", "/a/b?x=1"),
		flow("lab.invalid", "GET", "/a%2Fb?x=2"), flow("other.invalid", "GET", path),
	} {
		if f.Response == nil || f.Response.StatusCode != http.StatusForbidden {
			t.Fatal("recorder accepted changed request")
		}
	}
	if reported != 4 {
		t.Fatalf("reported %d refusals", reported)
	}
	f := flow("lab.invalid", "GET", path)
	if f.Response != nil {
		t.Fatal("unexpected refusal")
	}
	tr.connClosed(client)
	// Load rules and hooks after the header check, then run the actual sink.
	tr.SetRewriteRules(rules(t, nil, nil, rewrite.Rule{ID: 1, Phase: rewrite.PhaseRequest, Actions: []rewrite.Action{
		{Type: rewrite.ActionSetMethod, Value: "POST"}, {Type: rewrite.ActionSetPathQuery, Value: "/changed"},
	}}))
	hooks, errs := CompileHooks([]HookDef{{ID: 2, Enabled: true, Name: "mutation", Phase: rewrite.PhaseRequest,
		Source: `package hook
func OnRequest(req *Request) error { req.Path = "/edited"; return nil }`}}, nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	tr.SetTamperHooks(hooks)
	s.Request(f)
	if f.Request.Method != "GET" || f.Request.URL.String() != limit.URL || !tr.bypassRewritesForFlow(f) {
		t.Fatal("external request changed after validation")
	}
	ordinary := newFlow("lab.invalid", "GET", path, nil, nil)
	s.Request(ordinary)
	if ordinary.Request.Method != "POST" || ordinary.Request.URL.Path != "/edited" {
		t.Fatal("ordinary flow no longer applies both rules and hooks")
	}
}

func TestFingerprintPinReportsRecorderOriginFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		err        error
		wantReport bool
	}{
		{name: "origin failure", err: errors.New("origin closed before response headers"), wantReport: true},
		{name: "client cancellation", err: fmt.Errorf("request stopped: %w", context.Canceled)},
		{name: "client deadline", err: fmt.Errorf("request stopped: %w", context.DeadlineExceeded)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(chan error, 1)
			id := uuid.New()
			tr := &Traffic{}
			tr.routes.Store(id, &upstreamRoute{bypassRewrites: true, reportOriginFailure: func(err error) { got <- err }})
			f := newFlow("test.invalid", "GET", "/", nil, nil)
			f.ConnContext = &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{Id: id}}
			(&sink{t: tr}).Requestheaders(f)

			(&sink{t: tr}).RequestError(f, tc.err)
			select {
			case err := <-got:
				if !tc.wantReport {
					t.Fatalf("reported client-side cancellation as origin failure: %v", err)
				}
				if !errors.Is(err, tc.err) {
					t.Fatalf("reported origin failure = %v, want %v", err, tc.err)
				}
			default:
				if tc.wantReport {
					t.Fatal("fingerprint pin did not report recorder origin failure")
				}
			}
		})
	}
}

func TestFingerprintStreamFailureClosesDownstream(t *testing.T) {
	want := errors.New("origin body failed")
	reported := make(chan error, 1)
	downstream, client := net.Pipe()
	defer client.Close()

	f := &mproxy.Flow{
		Id: uuid.New(),
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{
			Conn: downstream,
		}},
	}
	tr := &Traffic{}
	tr.fingerprintFlows.Store(keyOf(f), &upstreamRoute{reportOriginFailure: func(err error) {
		reported <- err
	}})
	r := &fingerprintResponseReader{s: &sink{t: tr}, f: f}
	r.fail(want)

	select {
	case got := <-reported:
		if !errors.Is(got, want) {
			t.Fatalf("reported origin failure = %v, want %v", got, want)
		}
	default:
		t.Fatal("stream failure was not reported")
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("downstream remained open after stream failure: %v", err)
	}
}
