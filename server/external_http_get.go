package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/internal/external"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const externalHTTPBodyLimit = 4 << 10

// externalHTTPGetTool is a separate transport from Norma WebFetch and the
// configurable HTTP tool. Those clients discard body read errors. One external
// call performs at most one GET and only returns success after a complete body
// and an attributed, non-rewriting recorder route.
func (s *Server) externalHTTPGetTool(taskID int64, target string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: external.HTTPGet, Description: external.HTTPGetDescription,
		Schema: external.HTTPGetSchema(),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("external HTTP GET requires an exact broker approval")
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Result{}, err
			}
			message, err := s.externalHTTPGet(ctx, taskID, target, args.URL)
			if err != nil {
				return actool.Result{}, err
			}
			return actool.Text(message), nil
		},
	})
}

func exactExternalHTTPURL(raw, target string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 || !utf8.ValidString(raw) || target == "" {
		return nil, errors.New("invalid external HTTP URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") ||
		u.Opaque != "" || u.User != nil || u.Fragment != "" || u.Host == "" ||
		u.Hostname() != target || u.Path == "" || !strings.HasPrefix(u.Path, "/") || u.String() != raw {
		return nil, errors.New("external HTTP URL must be absolute and use the intent's exact host")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid external HTTP URL port")
		}
	}
	return u, nil
}

func (s *Server) externalHTTPGet(ctx context.Context, taskID int64, target, rawURL string) (string, error) {
	u, err := exactExternalHTTPURL(rawURL, target)
	if err != nil {
		return "", err
	}
	if s == nil || s.m == nil || s.m.Traffic() == nil || !s.m.TrafficEnabled() ||
		!agent.SandboxRequired() || taskID <= 0 {
		return "", errors.New("external HTTP recorder or sandbox unavailable")
	}
	identity := strconv.FormatInt(taskID, 10)
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	info, sandboxed := agent.SandboxRunInfoFromContext(ctx)
	if !scoped || !sandboxed || scope.TaskID != identity || scope.Enabled == nil || !scope.Enabled() ||
		info.TaskID != identity ||
		len(info.ScopeDomains)+len(info.ScopeCIDRs) != 1 ||
		(len(info.ScopeDomains) == 1 && info.ScopeDomains[0] != target) ||
		(len(info.ScopeCIDRs) == 1 && info.ScopeCIDRs[0] != target) {
		return "", errors.New("external HTTP intent scope unavailable")
	}
	// Refresh both the sandbox policy and the platform target/block rules at
	// the last gate. The proxy's pinned upstream path checks every connection.
	policy := agent.SandboxEgressPolicy(ctx)
	if policy == nil {
		return "", errors.New("external HTTP sandbox egress policy unavailable")
	}
	if err := policy.CheckURL(ctx, rawURL); err != nil {
		return "", fmt.Errorf("external HTTP sandbox denied URL: %w", err)
	}
	if result := intercept.GateRenderedURL(ctx, external.HTTPGet, rawURL); result.Code != "" {
		return "", errors.New("external HTTP target gate denied URL")
	}
	proxy := s.chooseHTTPToolProxy(httpExec{URL: rawURL, UseRecordingProxy: true})
	if proxy.own != "" || proxy.caFile == "" || agent.SandboxProxyHop(proxy.url) == "" {
		return "", errors.New("external HTTP recorder route unavailable")
	}
	pem, err := os.ReadFile(proxy.caFile)
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(pem) {
		return "", errors.New("external HTTP recorder CA unavailable")
	}
	transport, recorder := s.httpToolTransport(ctx, external.HTTPGet, proxy)
	if !recorder || transport == nil {
		return "", errors.New("external HTTP recorder transport unavailable")
	}
	policyFn := func(callCtx context.Context) *sandbox.EgressPolicy { return agent.SandboxEgressPolicy(callCtx) }
	transport = sandboxHTTPTransportVia(transport, policyFn, agent.SandboxProxyHop(proxy.url), nil)
	transport.DisableCompression = true
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("external HTTP redirect refused")
	}}
	callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var mu sync.Mutex
	var recorderErr error
	recordFailure := func(err error) {
		if err != nil {
			mu.Lock()
			recorderErr = errors.Join(recorderErr, err)
			mu.Unlock()
		}
	}
	callCtx = traffic.WithFingerprintPin(callCtx, recordFailure, recordFailure)
	req, err := http.NewRequestWithContext(callCtx, http.MethodGet, rawURL, nil)
	if err != nil || req.URL.String() != rawURL || req.URL.Host != u.Host {
		return "", errors.New("external HTTP request changed before dispatch")
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "artex-external-http-get/1")
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", errors.New("external HTTP request identity unavailable")
	}
	requestID := hex.EncodeToString(nonce[:])
	req.Header.Set("X-Artex-External-Call", requestID)
	return readExternalHTTPReceipt(client, req, identity, rawURL, func() error {
		mu.Lock()
		defer mu.Unlock()
		return recorderErr
	}, func(status int, body []byte) (string, error) {
		return externalHTTPRecorderReceipt(req.Context(), s.m.Traffic(), identity, rawURL, requestID, status, body)
	})
}

// readExternalHTTPReceipt runs the single send and accepts only a complete
// response. Kept separate from the gate/transport setup so malformed HTTP
// framing can be tested without any live target or task database.
func readExternalHTTPReceipt(client *http.Client, req *http.Request, identity, rawURL string,
	recorderFailure func() error, verifyRecorder func(int, []byte) (string, error)) (string, error) {
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("external HTTP transport uncertain: %w", err)
	}
	defer resp.Body.Close()
	observedErr := recorderFailure()
	if observedErr != nil || resp.Request == nil || resp.Request.URL.String() != rawURL ||
		resp.Request.Method != http.MethodGet || resp.StatusCode < 100 || resp.StatusCode > 599 ||
		resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", errors.New("external HTTP response or recorder route uncertain")
	}
	// EOF alone cannot prove completion for a close-delimited response. Keep
	// chunked responses unavailable too until the recorder can attest to their
	// terminal framing independently of the client.
	if resp.ContentLength < 0 {
		return "", errors.New("external HTTP response has no verifiable content length")
	}
	if resp.ContentLength > externalHTTPBodyLimit {
		return "", errors.New("external HTTP response exceeds complete-body limit")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, externalHTTPBodyLimit+1))
	observedErr = recorderFailure()
	if err != nil || observedErr != nil || len(body) > externalHTTPBodyLimit ||
		resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength || req.Context().Err() != nil {
		return "", errors.New("external HTTP body incomplete or recorder route uncertain")
	}
	exchangeID, err := verifyRecorder(resp.StatusCode, body)
	if err != nil || exchangeID == "" {
		return "", errors.New("external HTTP recorder receipt unavailable")
	}
	hash := sha256.Sum256(body)
	receipt := struct {
		TaskID        string `json:"task_id"`
		Method        string `json:"method"`
		URL           string `json:"url"`
		Status        int    `json:"status"`
		BodyBytes     int    `json:"body_bytes"`
		BodySHA256    string `json:"body_sha256"`
		Body          string `json:"body"`
		ContentLength int64  `json:"content_length"`
		ExchangeID    string `json:"exchange_id"`
		ObservedAt    string `json:"observed_at"`
	}{identity, http.MethodGet, rawURL, resp.StatusCode, len(body), hex.EncodeToString(hash[:]), string(body), resp.ContentLength, exchangeID, time.Now().UTC().Format(time.RFC3339Nano)}
	encoded, err := json.Marshal(receipt)
	if err != nil || len(encoded) > 16<<10 || !utf8.Valid(body) {
		return "", errors.New("external HTTP receipt cannot represent complete body")
	}
	return string(encoded), nil
}

func externalHTTPRecorderReceipt(ctx context.Context, recorder *traffic.Traffic, taskID, rawURL, requestID string,
	status int, body []byte) (string, error) {
	if recorder == nil || recorder.DB() == nil || requestID == "" {
		return "", errors.New("recorder unavailable")
	}
	lookup := func() (string, bool, error) {
		rows, err := recorder.DB().QueryContext(ctx, `SELECT e.id, e.resp_len, b.resp_body
 FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
 WHERE e.task_id=? AND e.url=? AND e.method='GET' AND e.status=?
   AND instr(b.req_head, ?) > 0
   AND NOT EXISTS (SELECT 1 FROM exchange_rewrites r WHERE r.exchange_id=e.id AND r.outcome='applied')
 LIMIT 2`, taskID, rawURL, status, "X-Artex-External-Call: "+requestID)
		if err != nil {
			return "", false, err
		}
		defer rows.Close()
		var id string
		for rows.Next() {
			var next string
			var length int
			var recorded []byte
			if err := rows.Scan(&next, &length, &recorded); err != nil {
				return "", false, err
			}
			if id != "" || length != len(body) || !bytes.Equal(recorded, body) {
				return "", false, errors.New("recorder response differs from transport")
			}
			id = next
		}
		if err := rows.Err(); err != nil {
			return "", false, err
		}
		return id, id != "", nil
	}
	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		id, ok, err := lookup()
		if err != nil || ok {
			return id, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "", errors.New("recorder did not persist an attributed exchange")
		case <-ticker.C:
		}
	}
}
