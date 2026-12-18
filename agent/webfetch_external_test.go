package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestExternalWebFetchLimit(t *testing.T) {
	requireSandboxForTest(t)
	const proxy = "http://127.0.0.1:8788"
	const approved = "https://lab.invalid/a%2Fb?x=1"
	registerRecordingProxy(t, proxy)
	limits := func(raw string) intercept.ExternalRequestLimit {
		return intercept.ExternalRequestLimit{Target: "lab.invalid", URL: raw}
	}
	base := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID: "7", ScopeDomains: []string{"lab.invalid", "other.invalid"},
	})
	lookups, calls := 0, 0
	base = sandbox.WithResolver(base, func(_ context.Context, _ string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	})
	build := func(ctx context.Context, proxy string) actool.CoreTool {
		w := NewWebFetchTool(ctx, proxy, "").(limitedWebFetch)
		// Exercise the actual sandbox wrapper with a terminal counter. No socket.
		w.CoreTool.(*sandboxScopeWebFetchTool).CoreTool = actool.Build(actool.Spec{Name: "WebFetch", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Text("fixture"), nil
		}})
		return w
	}
	check := func(w actool.CoreTool, ctx context.Context, input string, wantErr bool) {
		t.Helper()
		r, err := w.Call(ctx, []byte(input), &actool.ToolContext{})
		if err != nil || r.IsError != wantErr {
			t.Fatalf("input %s: error=%v result=%q", input, err, r.Flatten())
		}
	}
	for _, raw := range []string{"", "https://other.invalid/", "https://sub.lab.invalid/",
		"https://lab.invalid./", "https://user@lab.invalid/", "https://lab.invalid/#frag", "file://lab.invalid/a"} {
		ctx := intercept.WithExternalRequestLimit(base, limits(raw))
		check(build(ctx, proxy), ctx, fetchInputJSON(raw), true)
	}
	ctx := intercept.WithExternalRequestLimit(base, limits(approved))
	w := build(ctx, proxy)
	valid := fetchInputJSON(approved)
	check(w, base, valid, true)
	check(build(base, proxy), ctx, valid, true)
	check(build(ctx, ""), ctx, valid, true)
	check(w, ctx, fetchInputJSON("https://lab.invalid/a/b?x=1"), true)
	for _, extra := range []string{`"extract":true`, `"method":"POST"`, `"headers":{}`, `"URL":"https://other.invalid/"`} {
		check(w, ctx, strings.TrimSuffix(valid, "}")+","+extra+"}", true)
	}
	redirect := sandboxRedirectCheck(SandboxEgressPolicy(ctx), func(*http.Request, []*http.Request) error {
		t.Fatal("external redirect reached the next gate")
		return nil
	})
	for _, raw := range []string{approved, "https://lab.invalid/next", "https://other.invalid/", "https://sub.lab.invalid/"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil || redirect(req, nil) == nil {
			t.Fatalf("redirect %s, build error %v", raw, err)
		}
	}
	dial := SandboxScopeDialContext("WebFetch", SandboxEgressPolicy(ctx), func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unexpected dial")
		return nil, errors.New("unexpected dial")
	})
	if _, err := dial(ctx, "tcp", "lab.invalid:443"); err == nil {
		t.Fatal("direct dial accepted even without a recorder")
	}
	upstream := context.WithValue(ctx, recordingUpstreamKey{}, true)
	for _, addr := range []string{"other.invalid:443", "sub.lab.invalid:443", "lab.invalid:80"} {
		if _, err := dial(upstream, "tcp", addr); err == nil {
			t.Fatal(addr)
		}
	}
	if lookups != 0 || calls != 0 {
		t.Fatalf("denied requests reached %d lookups, %d handlers", lookups, calls)
	}
	check(w, ctx, valid, false)
	if lookups != 1 || calls != 1 {
		t.Fatalf("exact GET skipped sandbox or handler: lookups=%d calls=%d", lookups, calls)
	}
	// The permitted upstream leg must still resolve through the sandbox
	// and hand its checked IP, never the hostname, to the final dialer.
	stop := errors.New("end of offline fixture")
	pinned := SandboxScopeDialContext("WebFetch", SandboxEgressPolicy(ctx), func(_ context.Context, _, addr string) (net.Conn, error) {
		if addr != "192.0.2.1:443" {
			t.Fatalf("unexpected pinned address %q", addr)
		}
		return nil, stop
	})
	if _, err := pinned(upstream, "tcp", "lab.invalid:443"); !errors.Is(err, stop) || lookups != 2 {
		t.Fatalf("upstream pin: err=%v lookups=%d", err, lookups)
	}
	SetSandboxExecutor(nil)
	check(w, ctx, valid, true)
}

// Requires loopback listeners. A normal recorder pin can be rewritten and
// must be refused even if the task explicitly permits the local canary.
func TestExternalWebFetchRefusesMutableRecorder(t *testing.T) {
	requireSandboxForTest(t)
	pinNoiseOff(t)
	pair := newRedirectPair(t)
	tr := registerRealRecordingProxy(t)
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "7", ScopeCIDRs: []string{"127.0.0.1/32"}})
	ctx = intercept.WithExternalRequestLimit(ctx, intercept.ExternalRequestLimit{Target: "127.0.0.1", URL: pair.start})
	body, failed := callWebFetch(t, ctx, tr.ProxyAddr(), pair.start)
	if !failed || !strings.Contains(body, "external request requires an immutable") {
		t.Fatalf("expected recorder veto, error=%v result=%q", failed, body)
	}
	if pair.startHits.Load() != 0 || pair.finalHits.Load() != 0 {
		t.Fatal("denied request reached the origin or followed a redirect")
	}
}

// Characterization of Norma v0.4.14. A text result alone is insufficient
// evidence for the broker. Revisit this test when the dependency changes.
func TestWebFetchIncompleteBodyLooksSuccessful(t *testing.T) {
	client, fixture := net.Pipe()
	defer client.Close()
	defer fixture.Close()
	_ = fixture.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer fixture.Close()
		req, err := http.ReadRequest(bufio.NewReader(fixture))
		if err == nil && (req.Method != http.MethodGet || req.Host != "lab.invalid") {
			err = errors.New("unexpected request")
		}
		if err == nil {
			_, err = io.WriteString(fixture, "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npartial")
		}
		done <- err
	}()
	tool := actool.NewWebFetch(actool.WebFetchConfig{
		Proxy: "http://127.0.0.1:8788", DisableDirectRetry: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil },
	})
	res, err := tool.Call(t.Context(), []byte(fetchInputJSON("http://lab.invalid/")), &actool.ToolContext{})
	if fixtureErr := <-done; fixtureErr != nil {
		t.Fatal(fixtureErr)
	}
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "partial") {
		t.Fatalf("review dependency receipt handling: err=%v result=%q", err, res.Flatten())
	}
}
