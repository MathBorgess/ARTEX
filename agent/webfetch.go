package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// withWebFetch returns tools plus the WebFetch tool of an agent session. Every
// agent kind builds WebFetch here, one tool per run, so that its configuration
// can depend on the run: every redirect hop goes through the target gate
// (intercept.RedirectCheck), and every connection through the pinned dialer
// (intercept.PinnedDialer), on the client that uses proxy and on the direct
// retry client alike. ctx is the context of the run: when it carries a target
// scope the dialer never connects without one, and when that scope's gate is
// on the direct retry is turned off for the run, since it would leave without
// the proxy. The tool is added after the session's own tools, where agentcore
// adds it, so the tool list keeps its order. caCert is the recording proxy's
// CA, trusted to verify the HTTPS it re-signs. Each call goes through the shared
// egress governor (see governedFetch). tools is not modified.
// In ARTEX_SANDBOX=required mode each redirect hop is first checked against the
// task's egress policy (sandboxRedirectCheck): through a proxy the sandbox
// dialer only sees the proxy. When that proxy is the recording proxy
// (SandboxProxyHop) the dialer opens it without the egress check.
func withWebFetch(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	gated := scoped && scope.Enabled != nil && scope.Enabled()
	dialer := intercept.PinnedDialer("WebFetch", scoped)
	disableDirect := gated
	checkRedirect := intercept.RedirectCheck("WebFetch")
	limit, external := intercept.ExternalRequestLimitFromContext(ctx)
	var policyFn func(context.Context) *sandbox.EgressPolicy
	var hop string
	if SandboxRequired() {
		policyFn = func(callCtx context.Context) *sandbox.EgressPolicy {
			if external {
				current, ok := intercept.ExternalRequestLimitFromContext(callCtx)
				if !ok || current != limit || !SandboxRequired() {
					return nil
				}
			}
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			if external {
				return nil
			}
			return SandboxEgressPolicy(ctx)
		}
		hop = SandboxProxyHop(proxy)
		dialer = sandboxScopeDialContextDynamic("WebFetch", policyFn, hop, dialer)
		checkRedirect = sandboxRedirectCheckDynamic(policyFn, checkRedirect)
		disableDirect = true
	} else if caCert != "" {
		if taskID := recordingProxyTaskID(ctx, nil); taskID != "" {
			proxy = RecordingProxyTaskURLFor(proxy, taskID, false)
		}
	}
	dialer = trackWebFetchDialRefusal(dialer)
	checkRedirect = trackWebFetchRedirectRefusal(checkRedirect)
	webFetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: proxy, CACert: caCert, CheckRedirect: checkRedirect,
		DialContext: dialer, DisableDirectRetry: disableDirect})
	var wrapped actool.CoreTool = governedFetch{webFetch}
	if policyFn != nil {
		wrapped = &sandboxScopeWebFetchTool{CoreTool: wrapped, policyFn: policyFn}
	}
	wrapped = limitedWebFetch{CoreTool: wrapped, limit: limit, external: external, hop: hop}
	return append(tools[:len(tools):len(tools)], wrapped)
}

// A tool constructed outside an external call cannot be borrowed by one,
// including a tool constructed when sandbox mode was off.
type limitedWebFetch struct {
	actool.CoreTool
	limit    intercept.ExternalRequestLimit
	external bool
	hop      string
}

func (f limitedWebFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	limit, external := intercept.ExternalRequestLimitFromContext(ctx)
	if external || f.external {
		// Only the canonical single-field input is allowed, with no SDK options.
		expected, _ := json.Marshal(map[string]string{"url": limit.URL})
		u, err := url.Parse(limit.URL)
		if !external || !f.external || limit != f.limit || !SandboxRequired() || f.hop == "" ||
			err != nil || !limit.Allows(http.MethodGet, u) || string(input) != string(expected) {
			return actool.Errorf("Error: sandbox WebFetch blocked: unapproved external request"), nil
		}
	}
	return f.CoreTool.Call(ctx, input, tc)
}

// egressGovernor resolves the governor of a WebFetch call, once per call so a
// changed noise profile applies to the next call; a test may pin it.
var egressGovernor = egress.Current

// governedFetch runs each WebFetch call as one send under the egress governor
// (off by default; then the call runs unchanged). Under a noise profile it
// paces the call by the rate, jitter and concurrency of the URL's host, and
// nothing else: WebFetch calls are neither coalesced nor cached, since each
// tool carries its own proxy and redirect and dial gate (see egress.Do).
// Norma owns the HTTP client, so redirect hops are not paced separately and a
// 429/503 is not retried.
type governedFetch struct {
	actool.CoreTool
}

func (f governedFetch) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(input, &in) != nil {
		return f.CoreTool.Call(ctx, input, tc)
	}
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" {
		return f.CoreTool.Call(ctx, input, tc) // the tool reports the bad URL
	}
	return egress.Do(egressGovernor(), ctx, u, func() (actool.Result, error) {
		return f.CoreTool.Call(ctx, input, tc)
	})
}

// NewWebFetchTool builds a WebFetch tool configured for ctx (including
// ARTEX_SANDBOX=required scope enforcement when SandboxRequired() is true).
func NewWebFetchTool(ctx context.Context, proxy, caCert string) actool.CoreTool {
	tools := withWebFetch(ctx, nil, proxy, caCert)
	return tools[len(tools)-1]
}
