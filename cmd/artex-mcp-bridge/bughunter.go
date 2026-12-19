package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sys/unix"
)

const (
	bugHunterServerName = "artex-bughunter"
	bugHunterProfileArg = "--builtin-bughunter"
	bugHunterDataDir    = "bughunter"
	bugHunterReadLimit  = 1 << 20
	bugHunterOutputMax  = 14 << 10
)

// The suffixes preserve the 25 BugHunter MCP entry points. The four source
// pipeline entry points are replaced by plans that make no network or process
// calls. The harness must submit each resulting action separately to ARTEX.
var bugHunterNames = []string{
	"bughunter_research", "bughunter_scope_check", "bughunter_get_scope",
	"bughunter_recon", "bughunter_attack_surface", "bughunter_subdomains",
	"bughunter_endpoints", "bughunter_parameters", "bughunter_hunt",
	"bughunter_hunt_class", "bughunter_list_findings", "bughunter_get_finding",
	"bughunter_validate", "bughunter_get_validation", "bughunter_generate_report",
	"bughunter_get_report", "bughunter_get_evidence", "bughunter_memory_search",
	"bughunter_memory_get", "bughunter_memory_patterns", "bughunter_leads",
	"bughunter_next_lead", "bughunter_update_lead", "bughunter_program",
	"bughunter_program_policy",
}

var bugHunterPlanNames = map[string]bool{
	"bughunter_research": true, "bughunter_recon": true,
	"bughunter_hunt": true, "bughunter_hunt_class": true,
}

type bugHunterAdapter struct{ workspace string }

func (a bugHunterAdapter) toolName(short string) string {
	return "mcp__" + bugHunterServerName + "__" + short
}

func bugHunterSchema(required []string, properties map[string]any) map[string]any {
	s := map[string]any{"type": "object", "additionalProperties": false, "properties": properties}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func (a bugHunterAdapter) descriptors() []sandbox.MCPTool {
	target := map[string]any{"type": "string", "minLength": 1, "maxLength": 253}
	limit := map[string]any{"type": "integer", "minimum": 1, "maximum": 50}
	out := make([]sandbox.MCPTool, 0, len(bugHunterNames))
	for _, short := range bugHunterNames {
		properties := map[string]any{}
		var required []string
		description := "Read task-local BugHunter artifacts through the ARTEX broker."
		switch short {
		case "bughunter_get_scope":
			description = "Return the authoritative scope supplied by ARTEX for this call."
		case "bughunter_program", "bughunter_program_policy":
			properties["handle"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 64}
			required = []string{"handle"}
			description = "Read an already cached public program artifact in this task; no network request."
		case "bughunter_memory_search":
			properties["query"] = map[string]any{"type": "string", "maxLength": 256}
			properties["target"] = target
			properties["limit"] = limit
			required = []string{"query"}
		case "bughunter_memory_patterns":
			properties["target"] = target
			properties["tech"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 16}
		default:
			properties["target"] = target
			required = []string{"target"}
			switch short {
			case "bughunter_research":
				properties["mode"] = map[string]any{"type": "string", "enum": []string{"RECON", "HUNT", "VALIDATE", "REPORT", "FULL"}}
			case "bughunter_hunt_class":
				properties["vuln_class"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 64}
				required = append(required, "vuln_class")
			case "bughunter_subdomains", "bughunter_endpoints", "bughunter_parameters",
				"bughunter_list_findings", "bughunter_memory_get":
				properties["limit"] = limit
			case "bughunter_get_finding":
				properties["path"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 512}
				required = append(required, "path")
			case "bughunter_generate_report":
				properties["finding_id"] = map[string]any{"type": "string", "maxLength": 128}
			case "bughunter_update_lead":
				properties["lead_id"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
				properties["status"] = map[string]any{"type": "string", "enum": []string{"new", "investigating", "killed", "reported", "parked"}}
				properties["note"] = map[string]any{"type": "string", "maxLength": 512}
				properties["finding_id"] = map[string]any{"type": "string", "maxLength": 128}
				required = append(required, "lead_id", "status")
			}
		}
		switch short {
		case "bughunter_attack_surface", "bughunter_subdomains", "bughunter_endpoints", "bughunter_parameters":
			description = "Read existing task-local recon artifacts only. Missing artifacts return not_run, distinct from a present empty result; no discovery or network request."
		case "bughunter_list_findings":
			description = "List task-local BugHunter finding files. These are separate from ARTEX exploration graph findings."
		case "bughunter_validate", "bughunter_get_validation":
			description = "Read existing task-local validation.json and its recorded status; no validation test is performed."
		case "bughunter_get_evidence":
			description = "Read task-local validation.json. STORED requires a validated_finding with a proof field or linked evidence ID in that file; ARTEX does not replay target traffic."
		case "bughunter_generate_report", "bughunter_get_report":
			description = "List existing task-local report drafts; no report is generated or submitted."
		case "bughunter_update_lead":
			description = "Persistently update an existing lead in the task-local ledger. The reported state is only a local label; it does not submit a report."
		}
		if bugHunterPlanNames[short] {
			description = "plan_only=true: return individual calls for the harness; no scan, network request, subprocess or write."
		}
		if short == "bughunter_scope_check" {
			description = "Check the target against the authoritative ARTEX intent scope; caller cannot set scope."
		}
		out = append(out, sandbox.MCPTool{Name: a.toolName(short), Description: description, Schema: bugHunterSchema(required, properties)})
	}
	return out
}

func serveBugHunter(workspace string) error {
	_ = os.Remove(socket)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	defer os.Remove(socket)
	if err := os.Chmod(socket, 0600); err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: bugHunterBridgeHandler(bugHunterAdapter{workspace: workspace})}
	return srv.Serve(ln)
}

func bugHunterBridgeHandler(a bugHunterAdapter) http.Handler {
	gate := make(chan struct{}, 1)
	descriptors := a.descriptors()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/rpc" {
			http.NotFound(w, r)
			return
		}
		var req sandbox.MCPRequest
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, sandbox.MCPMaxBytes))
		d.DisallowUnknownFields()
		if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF ||
			req.Server != bugHunterServerName || req.TimeoutMS < 1 || req.TimeoutMS > sandbox.MaxTimeoutMS {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(req.TimeoutMS)*time.Millisecond)
		defer cancel()
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		case <-ctx.Done():
			return
		}
		var out sandbox.MCPResponse
		switch req.Method {
		case "list":
			out.Tools = descriptors
		case "call":
			result, err := a.call(ctx, req)
			if err != nil {
				// A write could have committed before an I/O error. Returning a
				// transport error makes the external broker mark it unknown.
				out.Error, out.Reset = "BugHunter call receipt unavailable", true
			} else {
				out.Result, _ = json.Marshal(result)
			}
		default:
			out.Error = "unknown method"
		}
		if ctx.Err() != nil {
			out = sandbox.MCPResponse{Error: "BugHunter deadline or cancellation", Reset: true}
		}
		raw, err := json.Marshal(out)
		if err != nil || len(raw) > sandbox.MCPMaxBytes {
			http.Error(w, "response too large", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
}

func (a bugHunterAdapter) call(ctx context.Context, req sandbox.MCPRequest) (actool.Result, error) {
	short, ok := strings.CutPrefix(req.Name, "mcp__"+bugHunterServerName+"__")
	if !ok || !slices.Contains(bugHunterNames, short) {
		return actool.Errorf("unknown BugHunter tool"), nil
	}
	var in map[string]json.RawMessage
	if len(req.Input) > 16<<10 || json.Unmarshal(req.Input, &in) != nil || in == nil {
		return actool.Errorf("invalid tool arguments"), nil
	}
	defs := a.descriptors()
	var schema map[string]any
	for _, d := range defs {
		if d.Name == req.Name {
			schema = d.Schema
			break
		}
	}
	if err := validateBugHunterInput(schema, in); err != nil {
		return actool.Errorf("invalid tool arguments"), nil
	}
	if err := ctx.Err(); err != nil {
		return actool.Result{}, err
	}
	payload, err := a.run(ctx, short, in, req.ScopeDomains, req.ScopeCIDRs)
	if err != nil {
		return actool.Result{}, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return actool.Result{}, err
	}
	if len(raw) > bugHunterOutputMax {
		return actool.Errorf("task artifact response exceeds limit"), nil
	}
	return actool.Text(string(raw)), nil
}

func validateBugHunterInput(schema map[string]any, input map[string]json.RawMessage) error {
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]string)
	for _, name := range required {
		raw, ok := input[name]
		if !ok || string(raw) == "null" {
			return errors.New("missing required argument")
		}
	}
	for name, raw := range input {
		spec, ok := props[name].(map[string]any)
		if !ok || string(raw) == "null" {
			return errors.New("unknown or null argument")
		}
		switch spec["type"] {
		case "string":
			var value string
			if json.Unmarshal(raw, &value) != nil {
				return errors.New("invalid string")
			}
			if max, ok := spec["maxLength"].(int); ok && len(value) > max {
				return errors.New("long string")
			}
			if min, ok := spec["minLength"].(int); ok && len(value) < min {
				return errors.New("short string")
			}
			if enum, ok := spec["enum"].([]string); ok && !slices.Contains(enum, value) {
				return errors.New("invalid enum")
			}
		case "integer":
			var value int
			if json.Unmarshal(raw, &value) != nil {
				return errors.New("invalid integer")
			}
			if min, ok := spec["minimum"].(int); ok && value < min {
				return errors.New("small integer")
			}
			if max, ok := spec["maximum"].(int); ok && value > max {
				return errors.New("invalid limit")
			}
		case "array":
			var values []string
			if json.Unmarshal(raw, &values) != nil {
				return errors.New("invalid array")
			}
			if max, ok := spec["maxItems"].(int); ok && len(values) > max {
				return errors.New("invalid array")
			}
		}
	}
	return nil
}

func bhString(in map[string]json.RawMessage, name string) string {
	var value string
	_ = json.Unmarshal(in[name], &value)
	return value
}

func bhLimit(in map[string]json.RawMessage, fallback int) int {
	var n int
	if json.Unmarshal(in["limit"], &n) == nil && n >= 1 && n <= 50 {
		return n
	}
	return fallback
}

func bhScopeTarget(target string, domains, cidrs []string) bool {
	if target == "" || len(domains)+len(cidrs) != 1 {
		return false
	}
	return len(domains) == 1 && domains[0] == target || len(cidrs) == 1 && cidrs[0] == target
}

func bhSafeName(name string) bool {
	if len(name) == 0 || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '-') {
			return false
		}
	}
	return !strings.Contains(name, "..")
}

func bhValidTarget(target string) bool {
	if bhSafeName(target) {
		return true
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		return addr.String() == target
	}
	if prefix, err := netip.ParsePrefix(target); err == nil {
		return prefix.String() == target
	}
	return false
}

func bhTargetKey(target string) string {
	if bhSafeName(target) {
		return target
	}
	sum := sha256.Sum256([]byte(target))
	return fmt.Sprintf("scope-%x", sum[:12])
}

// All artifact access begins at the task's mounted workspace. os.Root confines
// initial setup; individual paths are opened component by component without
// following symlinks so a concurrent replacement cannot switch target trees.
func (a bugHunterAdapter) root(create bool) (*os.Root, error) {
	workspace, err := os.OpenRoot(a.workspace)
	if err != nil {
		return nil, err
	}
	defer workspace.Close()
	if create {
		if err := workspace.Mkdir(bugHunterDataDir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	st, err := workspace.Lstat(bugHunterDataDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fs.ErrNotExist
	}
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("task BugHunter artifact root is unavailable")
	}
	return workspace.OpenRoot(bugHunterDataDir)
}

func (a bugHunterAdapter) read(rel string) ([]byte, error) {
	root, err := a.root(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = root.Close()
	f, err := bhOpenNoFollow(a.workspace, path.Join(bugHunterDataDir, rel), unix.O_RDONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return bhReadBounded(f)
}

// bhOpenNoFollow pins each directory before opening the next component. A
// single Lstat followed by OpenRoot would still permit an in-workspace symlink
// swap between the two calls.
func bhOpenNoFollow(workspace, rel string, flags, perm int) (*os.File, error) {
	if !fs.ValidPath(rel) || rel == "." {
		return nil, errors.New("invalid artifact path")
	}
	fd, err := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	components := strings.Split(rel, "/")
	for i, component := range components {
		openFlags := unix.O_RDONLY | unix.O_DIRECTORY
		if i == len(components)-1 {
			openFlags = flags | unix.O_NONBLOCK
		}
		next, openErr := unix.Openat(fd, component, openFlags|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm))
		_ = unix.Close(fd)
		if openErr != nil {
			return nil, openErr
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), rel), nil
}

func bhReadBounded(f *os.File) ([]byte, error) {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !bhSingleLink(st) || st.Size() > bugHunterReadLimit {
		return nil, errors.New("artifact is not a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, bugHunterReadLimit+1))
	if err != nil || len(b) > bugHunterReadLimit {
		return nil, errors.New("artifact exceeds read limit")
	}
	return b, nil
}

func bhSingleLink(st os.FileInfo) bool {
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}

func bhLines(raw []byte, limit int) (int, []string) {
	var out []string
	total := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		total++
		if len(out) < limit {
			if len(line) > 512 {
				line = line[:512]
			}
			out = append(out, bhRedact(line))
		}
	}
	return total, out
}

var bhSecret = regexp.MustCompile("(?i)(artex_ext_[a-z0-9_-]+|bearer[[:space:]]+[^[:space:]]+|authorization|cookie[:=][^[:space:]]*|password|api[_-]?key|token[[:space:]]*[:=][^[:space:]]*|secret|sk-[a-z0-9_-]{12,}|eyj[a-z0-9_-]+\\.[^[:space:]]+|://[^/[:space:]]+@)")

func bhRedact(s string) string {
	// Replacing just a key such as "Authorization" could leave its value
	// visible. Drop the whole value or line when a credential marker appears.
	if bhSecret.MatchString(s) {
		return "[redacted]"
	}
	return s
}

func bhJSON(raw []byte) (any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil, errors.New("invalid task artifact JSON")
	}
	return bhScrub(value), nil
}

func bhScrub(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if bhSecret.MatchString(key) {
				out["redacted_field"] = "[redacted]"
			} else {
				out[key] = bhScrub(item)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, bhScrub(item))
		}
		return out
	case string:
		if len(v) > 1024 {
			v = v[:1024]
		}
		return bhRedact(v)
	default:
		return value
	}
}

func bhDigest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func bhArtifactPath(target, sub string) string {
	return path.Join("recon", bhTargetKey(target), sub)
}

func (a bugHunterAdapter) run(ctx context.Context, short string, in map[string]json.RawMessage, domains, cidrs []string) (any, error) {
	if len(domains)+len(cidrs) != 1 {
		return map[string]any{"status": "denied", "reason": "one authoritative ARTEX scope root is required"}, nil
	}
	if short == "bughunter_get_scope" {
		return map[string]any{"status": "completed", "domains": domains, "cidrs": cidrs, "source": "artex_runner_request"}, nil
	}
	if short == "bughunter_program" || short == "bughunter_program_policy" {
		return a.program(short, bhString(in, "handle"))
	}
	target := bhString(in, "target")
	if target == "" && (short == "bughunter_memory_search" || short == "bughunter_memory_patterns") {
		if len(domains) == 1 {
			target = domains[0]
		} else {
			target = cidrs[0]
		}
	}
	if !bhScopeTarget(target, domains, cidrs) || !bhValidTarget(target) {
		return map[string]any{"status": "denied", "reason": "target differs from the ARTEX intent scope"}, nil
	}
	if bugHunterPlanNames[short] {
		return a.plan(short, target, in), nil
	}
	switch short {
	case "bughunter_scope_check":
		return map[string]any{"status": "completed", "target": target, "in_scope": true, "scope_source": "artex_runner_request"}, nil
	case "bughunter_attack_surface":
		counts := map[string]int{}
		present := map[string]bool{}
		presentCount := 0
		for _, rel := range []string{"subdomains/all.txt", "live/urls.txt", "urls/all.txt", "params/all.txt"} {
			raw, err := a.read(bhArtifactPath(target, rel))
			if err != nil {
				return nil, err
			}
			n, _ := bhLines(raw, 0)
			counts[rel] = n
			present[rel] = raw != nil
			if raw != nil {
				presentCount++
			}
		}
		status := "partial"
		if presentCount == 0 {
			status = "not_run"
		} else if present["subdomains/all.txt"] &&
			(present["live/urls.txt"] || present["urls/all.txt"]) && present["params/all.txt"] {
			status = "completed"
		}
		return map[string]any{"status": status, "target": target, "counts": counts,
			"artifact_present": present, "source": "task_workspace"}, nil
	case "bughunter_subdomains", "bughunter_endpoints", "bughunter_parameters":
		return a.reconList(short, target, bhLimit(in, 50))
	case "bughunter_list_findings":
		return a.listFindings(target, bhLimit(in, 20))
	case "bughunter_get_finding":
		return a.getFinding(target, bhString(in, "path"))
	case "bughunter_validate", "bughunter_get_validation":
		return a.validation(target)
	case "bughunter_generate_report", "bughunter_get_report":
		return a.reports(target, bhString(in, "finding_id"))
	case "bughunter_get_evidence":
		return a.evidence(target)
	case "bughunter_memory_search", "bughunter_memory_get", "bughunter_memory_patterns":
		return a.memory(short, target, in)
	case "bughunter_leads", "bughunter_next_lead", "bughunter_update_lead":
		return a.leads(ctx, short, target, in)
	}
	return map[string]any{"status": "denied", "reason": "tool is unavailable"}, nil
}

func (a bugHunterAdapter) plan(short, target string, in map[string]json.RawMessage) map[string]any {
	mode := bhString(in, "mode")
	if mode == "" {
		mode = "RECON"
	}
	step := func(name string, args map[string]any) map[string]any {
		return map[string]any{"tool": a.toolName(name), "arguments": args}
	}
	var steps []map[string]any
	addRecon := func() {
		steps = append(steps,
			step("bughunter_scope_check", map[string]any{"target": target}),
			step("bughunter_subdomains", map[string]any{"target": target, "limit": 50}),
			step("bughunter_endpoints", map[string]any{"target": target, "limit": 50}),
			step("bughunter_parameters", map[string]any{"target": target, "limit": 50}),
			step("bughunter_attack_surface", map[string]any{"target": target}))
	}
	addHunt := func() {
		steps = append(steps,
			step("bughunter_next_lead", map[string]any{"target": target}),
			step("bughunter_list_findings", map[string]any{"target": target, "limit": 20}))
	}
	switch short {
	case "bughunter_recon":
		addRecon()
	case "bughunter_hunt", "bughunter_hunt_class":
		addHunt()
	case "bughunter_research":
		switch mode {
		case "RECON":
			addRecon()
		case "HUNT":
			addHunt()
		case "VALIDATE":
			steps = append(steps, step("bughunter_get_validation", map[string]any{"target": target}),
				step("bughunter_get_evidence", map[string]any{"target": target}))
		case "REPORT":
			steps = append(steps, step("bughunter_get_report", map[string]any{"target": target}))
		case "FULL":
			addRecon()
			addHunt()
			steps = append(steps, step("bughunter_get_validation", map[string]any{"target": target}),
				step("bughunter_get_evidence", map[string]any{"target": target}),
				step("bughunter_get_report", map[string]any{"target": target}))
		}
	}
	return map[string]any{
		"status": "plan_ready", "plan_only": true, "network_effect": false,
		"target": target, "mode": mode, "vuln_class": bhString(in, "vuln_class"),
		"steps":          steps,
		"active_testing": "Use an enabled ARTEX single-request network tool for each probe; this plan does not perform discovery or scanning.",
	}
}

func (a bugHunterAdapter) reconList(short, target string, limit int) (any, error) {
	files := []string{"subdomains/all.txt"}
	switch short {
	case "bughunter_endpoints":
		files = []string{"live/urls.txt", "urls/all.txt"}
	case "bughunter_parameters":
		files = []string{"params/all.txt"}
	}
	var raw []byte
	var err error
	used := files[0]
	found := false
	for _, rel := range files {
		candidate, readErr := a.read(bhArtifactPath(target, rel))
		err = readErr
		if err != nil {
			return nil, err
		}
		if candidate != nil && !found {
			raw, used, found = candidate, rel, true
		}
		if len(candidate) > 0 {
			raw, used = candidate, rel
			break
		}
	}
	if !found {
		return map[string]any{"status": "not_run", "target": target, "source": "task_workspace",
			"path": bhArtifactPath(target, used), "artifact_present": false,
			"total": nil, "items": []string{}, "reason": "no task-local recon artifact"}, nil
	}
	total, items := bhLines(raw, limit)
	return map[string]any{"status": "completed", "target": target, "source": "task_workspace",
		"path": bhArtifactPath(target, used), "artifact_present": true, "total": total, "items": items}, nil
}

func (a bugHunterAdapter) subroot(rel string) (*os.File, error) {
	root, err := a.root(false)
	if err != nil {
		return nil, err
	}
	_ = root.Close()
	return bhOpenNoFollow(a.workspace, path.Join(bugHunterDataDir, rel), unix.O_RDONLY|unix.O_DIRECTORY, 0)
}

func (a bugHunterAdapter) listFiles(rel string, limit int, suffixes []string) ([]string, error) {
	root, err := a.subroot(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	var files []string
	visited := 0
	err = bhWalkFiles(root, "", 0, limit, suffixes, &visited, &files)
	if err != nil {
		return nil, err
	}
	return files, nil
}

func bhWalkFiles(dir *os.File, prefix string, depth, limit int, suffixes []string, visited *int, files *[]string) error {
	remaining := 2001 - *visited
	if remaining <= 0 {
		return errors.New("too many task artifact paths")
	}
	entries, err := dir.ReadDir(remaining)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		*visited++
		if *visited > 2000 {
			return errors.New("too many task artifact paths")
		}
		if len(*files) >= limit {
			return nil
		}
		name := path.Join(prefix, entry.Name())
		if entry.IsDir() {
			if depth >= 3 {
				continue
			}
			fd, err := unix.Openat(int(dir.Fd()), entry.Name(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			child := os.NewFile(uintptr(fd), name)
			err = bhWalkFiles(child, name, depth+1, limit, suffixes, visited, files)
			_ = child.Close()
			if err != nil {
				return err
			}
			continue
		}
		var stat unix.Stat_t
		if err := unix.Fstatat(int(dir.Fd()), entry.Name(), &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 1 {
			continue
		}
		for _, ext := range suffixes {
			if strings.HasSuffix(name, ext) {
				*files = append(*files, name)
				break
			}
		}
	}
	return nil
}

func (a bugHunterAdapter) listFindings(target string, limit int) (any, error) {
	rel := path.Join("findings", bhTargetKey(target))
	files, err := a.listFiles(rel, limit, []string{".json", ".md", ".txt"})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "completed", "target": target, "source": "task_workspace", "findings": files}, nil
}

func (a bugHunterAdapter) getFinding(target, requested string) (any, error) {
	prefix := "findings/" + bhTargetKey(target) + "/"
	if strings.HasPrefix(requested, prefix) {
		requested = strings.TrimPrefix(requested, prefix)
	}
	if !fs.ValidPath(requested) || requested == "." {
		return map[string]any{"status": "denied", "reason": "finding path must stay inside this target"}, nil
	}
	raw, err := a.read(path.Join("findings", bhTargetKey(target), requested))
	if errors.Is(err, fs.ErrNotExist) || err == nil && raw == nil {
		return map[string]any{"status": "not_found", "target": target}, nil
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return map[string]any{"status": "denied", "reason": "finding path is not an in-target regular path"}, nil
	}
	if err != nil {
		return nil, err
	}
	preview := bhRedact(string(raw))
	if len(preview) > 8000 {
		preview = preview[:8000]
	}
	return map[string]any{"status": "completed", "target": target, "path": requested,
		"content_preview": preview, "content_sha256": bhDigest(raw), "truncated": len(raw) > 8000}, nil
}

func (a bugHunterAdapter) validation(target string) (any, error) {
	raw, err := a.read(path.Join("findings", bhTargetKey(target), "validation.json"))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		validationStatus := "not_run"
		if raw != nil {
			validationStatus = "unknown"
		}
		return map[string]any{"status": "insufficient_data", "target": target,
			"artifact_present": raw != nil, "validation_status": validationStatus,
			"validation": nil, "reason": "task-local validation artifact is missing or empty"}, nil
	}
	value, err := bhJSON(raw)
	if err != nil {
		return nil, err
	}
	if value == nil {
		return map[string]any{"status": "insufficient_data", "target": target,
			"artifact_present": true, "validation_status": "unknown",
			"validation": nil, "reason": "task-local validation artifact contains no evidence"}, nil
	}
	validation, ok := value.(map[string]any)
	validationStatus, _ := validation["status"].(string)
	if !ok || len(validation) == 0 {
		return map[string]any{"status": "insufficient_data", "target": target,
			"artifact_present": true, "validation_status": "unknown", "validation": value,
			"reason": "task-local validation artifact has no recorded result",
			"source": "task_workspace", "content_sha256": bhDigest(raw)}, nil
	}
	if validationStatus == "" {
		validationStatus = "unknown"
	}
	return map[string]any{"status": "completed", "target": target, "artifact_present": true,
		"validation_status": validationStatus, "validation": value,
		"source": "task_workspace", "content_sha256": bhDigest(raw)}, nil
}

func (a bugHunterAdapter) evidence(target string) (any, error) {
	raw, err := a.read(path.Join("findings", bhTargetKey(target), "validation.json"))
	if err != nil {
		return nil, err
	}
	value, err := bhJSON(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || value == nil {
		validationStatus := "not_run"
		if raw != nil {
			validationStatus = "unknown"
		}
		return map[string]any{"status": "insufficient_data", "target": target,
			"artifact_present": raw != nil, "evidence_type": "UNVERIFIED",
			"validation_status": validationStatus, "observed_by_artex": false, "source": "task_workspace",
			"reason": "no task-local validation evidence"}, nil
	}
	validation, ok := value.(map[string]any)
	validationStatus, _ := validation["status"].(string)
	if validationStatus == "" {
		validationStatus = "unknown"
	}
	status, evidenceType := "insufficient_data", "UNVERIFIED"
	if ok && validationStatus == "validated_finding" && bhValidationHasProof(validation) {
		status, evidenceType = "completed", "STORED"
	}
	result := map[string]any{"status": status, "target": target, "artifact_present": true,
		"validation_status": validationStatus, "evidence_type": evidenceType,
		"observed_by_artex": false, "source": "task_workspace",
		"validation": value, "content_sha256": bhDigest(raw)}
	if status != "completed" {
		result["reason"] = "no validated finding with a nonempty stored proof or linked evidence ID"
	}
	return result, nil
}

func bhValidationHasProof(validation map[string]any) bool {
	if reasons, ok := validation["rejection_reasons"].([]any); ok && len(reasons) > 0 {
		return false
	}
	if verdict, present := validation["gate_verdict"]; present && verdict != "pass" {
		return false
	}
	if verifier, present := validation["verifier"]; present {
		result, ok := verifier.(map[string]any)
		if !ok || result["confirmed"] != true {
			return false
		}
	}
	if rawGates, present := validation["gates"]; present {
		gates, ok := rawGates.(map[string]any)
		if !ok {
			return false
		}
		for _, gate := range []string{"is_real", "in_scope", "exploitable", "not_duplicate"} {
			result, ok := gates[gate].(map[string]any)
			if !ok || result["passed"] != true {
				return false
			}
		}
	}
	if validation["evidence_linked"] == true {
		if id, ok := validation["evidence_id"].(string); ok && strings.TrimSpace(id) != "" && id != "[redacted]" {
			return true
		}
	}
	proof, _ := validation["curl_poc"].(string)
	if proof == "" {
		if finding, ok := validation["finding"].(map[string]any); ok {
			proof, _ = finding["curl_poc"].(string)
		}
	}
	return strings.TrimSpace(proof) != "" && proof != "[redacted]"
}

func (a bugHunterAdapter) reports(target, findingID string) (any, error) {
	files, err := a.listFiles(path.Join("reports", bhTargetKey(target)), 20, []string{".md"})
	if err != nil {
		return nil, err
	}
	if findingID != "" {
		var filtered []string
		for _, name := range files {
			if strings.Contains(name, findingID) {
				filtered = append(filtered, name)
			}
		}
		files = filtered
	}
	if len(files) == 0 {
		return map[string]any{"status": "insufficient_data", "target": target,
			"reports": []string{}, "reason": "no task-local report draft",
			"source": "task_workspace", "no_auto_submit": true}, nil
	}
	return map[string]any{"status": "completed", "target": target, "reports": files,
		"source": "task_workspace", "no_auto_submit": true}, nil
}

func bhRows(raw []byte) ([]map[string]any, error) {
	var rows []map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil || row == nil {
			return nil, errors.New("invalid task artifact JSONL")
		}
		rows = append(rows, row)
		if len(rows) > 2000 {
			return nil, errors.New("too many task artifact rows")
		}
	}
	return rows, nil
}

func (a bugHunterAdapter) memory(short, target string, in map[string]json.RawMessage) (any, error) {
	rel := "memory/journal.jsonl"
	if short == "bughunter_memory_patterns" {
		rel = "memory/patterns.jsonl"
	}
	raw, err := a.read(rel)
	if err != nil {
		return nil, err
	}
	rows, err := bhRows(raw)
	if err != nil {
		return nil, err
	}
	limit := bhLimit(in, 30)
	if short == "bughunter_memory_patterns" {
		limit = 50
	}
	query := strings.ToLower(bhString(in, "query"))
	var tech []string
	_ = json.Unmarshal(in["tech"], &tech)
	var matched []any
	for _, row := range rows {
		if rowTarget, _ := row["target"].(string); rowTarget != target {
			continue
		}
		encoded, _ := json.Marshal(row)
		if query != "" && !strings.Contains(strings.ToLower(string(encoded)), query) {
			continue
		}
		if len(tech) > 0 {
			lower := strings.ToLower(string(encoded))
			found := false
			for _, item := range tech {
				if item != "" && strings.Contains(lower, strings.ToLower(item)) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		matched = append(matched, bhScrub(row))
		if len(matched) >= limit {
			break
		}
	}
	key := "hits"
	if short == "bughunter_memory_patterns" {
		key = "patterns"
	}
	return map[string]any{"status": "completed", "target": target, "source": "task_workspace", key: matched}, nil
}

func (a bugHunterAdapter) leadRows(target string) ([]map[string]any, error) {
	raw, err := a.read(path.Join("memory", "leads", bhTargetKey(target)+".jsonl"))
	if err != nil {
		return nil, err
	}
	return bhLeadRows(raw, target)
}

func bhLeadRows(raw []byte, target string) ([]map[string]any, error) {
	rows, err := bhRows(raw)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row["target"] != target {
			return nil, errors.New("lead artifact contains a foreign target")
		}
	}
	return rows, nil
}

func bhLeadRank(row map[string]any) int {
	switch row["priority"] {
	case "high":
		return 0
	case "med":
		return 1
	case "low":
		return 2
	default:
		return 3
	}
}

func (a bugHunterAdapter) leads(ctx context.Context, short, target string, in map[string]json.RawMessage) (any, error) {
	if short == "bughunter_update_lead" {
		return a.updateLead(ctx, target, in)
	}
	rows, err := a.leadRows(target)
	if err != nil {
		return nil, err
	}
	if short == "bughunter_next_lead" {
		var candidates []map[string]any
		for _, row := range rows {
			if row["status"] == "new" {
				candidates = append(candidates, row)
			}
		}
		sort.SliceStable(candidates, func(i, j int) bool {
			pi, pj := bhLeadRank(candidates[i]), bhLeadRank(candidates[j])
			if pi != pj {
				return pi < pj
			}
			return fmt.Sprint(candidates[i]["created"]) < fmt.Sprint(candidates[j]["created"])
		})
		if len(candidates) == 0 {
			return map[string]any{"status": "completed", "target": target, "lead": nil}, nil
		}
		return map[string]any{"status": "completed", "target": target, "lead": bhScrub(candidates[0])}, nil
	}
	var visible []any
	for _, row := range rows {
		visible = append(visible, bhScrub(row))
		if len(visible) >= 50 {
			break
		}
	}
	return map[string]any{"status": "completed", "target": target, "source": "task_workspace", "leads": visible}, nil
}

func (a bugHunterAdapter) updateLead(ctx context.Context, target string, in map[string]json.RawMessage) (any, error) {
	leadID, status := bhString(in, "lead_id"), bhString(in, "status")
	if !bhSafeName(leadID) || !slices.Contains([]string{"new", "investigating", "killed", "reported", "parked"}, status) {
		return map[string]any{"status": "denied", "reason": "invalid lead identifier or state"}, nil
	}
	root, err := a.root(true)
	if err != nil {
		return nil, err
	}
	_ = root.Close()
	dataDir, err := bhOpenNoFollow(a.workspace, bugHunterDataDir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("open BugHunter directory: %w", err)
	}
	defer dataDir.Close()
	memoryDir, err := bhMkdirChild(dataDir, "memory")
	if err != nil {
		return nil, fmt.Errorf("open memory directory: %w", err)
	}
	defer memoryDir.Close()
	leadsDir, err := bhMkdirChild(memoryDir, "leads")
	if err != nil {
		return nil, fmt.Errorf("open leads directory: %w", err)
	}
	defer leadsDir.Close()
	key := bhTargetKey(target)
	lockFD, err := unix.Openat(int(leadsDir.Fd()), key+".jsonl.lock",
		unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if errors.Is(err, unix.EEXIST) {
		lockFD, err = unix.Openat(int(leadsDir.Fd()), key+".jsonl.lock",
			unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("open lead lock: %w", err)
	}
	lock := os.NewFile(uintptr(lockFD), key+".jsonl.lock")
	defer lock.Close()
	if st, err := lock.Stat(); err != nil || !st.Mode().IsRegular() || !bhSingleLink(st) {
		return nil, errors.New("lead lock is not a regular file")
	}
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	raw, err := bhReadFromDir(leadsDir, key+".jsonl")
	if err != nil {
		return nil, fmt.Errorf("read lead ledger: %w", err)
	}
	rows, err := bhLeadRows(raw, target)
	if err != nil {
		return nil, err
	}
	found := false
	for _, row := range rows {
		if row["id"] != leadID {
			continue
		}
		found = true
		row["status"] = status
		if note := bhString(in, "note"); note != "" {
			row["note"] = bhRedact(note)
		}
		if findingID := bhString(in, "finding_id"); findingID != "" {
			row["finding_id"] = findingID
		}
		row["updated"] = time.Now().UTC().Format(time.RFC3339)
		break
	}
	if !found {
		return map[string]any{"status": "not_found", "target": target, "lead_id": leadID}, nil
	}
	var encoded []byte
	for _, row := range rows {
		line, err := json.Marshal(row)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, line...)
		encoded = append(encoded, '\n')
	}
	if len(encoded) > bugHunterReadLimit {
		return nil, errors.New("lead ledger exceeds write limit")
	}
	tmpName := fmt.Sprintf("%s.jsonl.tmp.%d.%d", key, os.Getpid(), time.Now().UnixNano())
	tmpFD, err := unix.Openat(int(leadsDir.Fd()), tmpName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("create lead temp file: %w", err)
	}
	f := os.NewFile(uintptr(tmpFD), tmpName)
	if _, err = f.Write(encoded); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = unix.Unlinkat(int(leadsDir.Fd()), tmpName, 0)
		return nil, err
	}
	if err := unix.Renameat(int(leadsDir.Fd()), tmpName, int(leadsDir.Fd()), key+".jsonl"); err != nil {
		_ = unix.Unlinkat(int(leadsDir.Fd()), tmpName, 0)
		return nil, fmt.Errorf("replace lead ledger: %w", err)
	}
	if err := unix.Fsync(int(leadsDir.Fd())); err != nil {
		return nil, err
	}
	return map[string]any{"status": "completed", "target": target, "lead_id": leadID, "new_status": status,
		"source": "task_workspace"}, nil
}

func bhMkdirChild(dir *os.File, name string) (*os.File, error) {
	if err := unix.Mkdirat(int(dir.Fd()), name, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func bhReadFromDir(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return bhReadBounded(f)
}

func (a bugHunterAdapter) program(short, handle string) (any, error) {
	if !bhSafeName(handle) || strings.Contains(handle, ".") {
		return map[string]any{"status": "denied", "reason": "invalid program handle"}, nil
	}
	file := "stats.json"
	if short == "bughunter_program_policy" {
		file = "policy.md"
	}
	rel := path.Join("programs", handle, file)
	raw, err := a.read(rel)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return map[string]any{"status": "insufficient_data", "handle": handle,
			"reason": "no task-local cached program artifact; this adapter does not fetch HackerOne"}, nil
	}
	if file == "stats.json" {
		value, err := bhJSON(raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "completed", "handle": handle, "source": "task_workspace_cache",
			"data": value, "content_sha256": bhDigest(raw)}, nil
	}
	preview := bhRedact(string(raw))
	if len(preview) > 8000 {
		preview = preview[:8000]
	}
	return map[string]any{"status": "completed", "handle": handle, "source": "task_workspace_cache",
		"policy_preview": preview, "content_sha256": bhDigest(raw), "truncated": len(raw) > 8000}, nil
}
