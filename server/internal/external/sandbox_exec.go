package external

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SandboxExec is a broker primitive, not a general argv or shell interface.
// Every profile must have a code-reviewed executable and argument validator.
const SandboxExec = "sandbox_exec"

const fixturePrintf = "fixture_printf"

type sandboxExecInput struct {
	Profile   string   `json:"profile"`
	Args      []string `json:"args"`
	TimeoutMS int      `json:"timeout_ms"`
}

func sandboxExecSchema() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"required": []string{"profile", "args", "timeout_ms"},
		"properties": map[string]any{
			"profile": map[string]any{"type": "string", "enum": []string{fixturePrintf},
				"description": "Operator-enabled, code-reviewed executable profile. No command string or executable path."},
			"args": map[string]any{"type": "array", "minItems": 1, "maxItems": 1,
				"description": "fixture_printf accepts one non-sensitive UTF-8 string; it is never interpreted as a format or command.",
				"items":       map[string]any{"type": "string", "minLength": 1, "maxLength": 256}},
			"timeout_ms": map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
		},
	}
}

func parseSandboxExecInput(raw json.RawMessage) (sandboxExecInput, error) {
	var input sandboxExecInput
	if !uniqueValue(json.NewDecoder(bytes.NewReader(raw)), 0) ||
		validateToolInput(sandboxExecSchema(), raw) != nil || json.Unmarshal(raw, &input) != nil ||
		input.Profile != fixturePrintf || len(input.Args) != 1 || input.TimeoutMS < 1 || input.TimeoutMS > 5000 ||
		len(input.Args[0]) == 0 || len(input.Args[0]) > 256 || !utf8.ValidString(input.Args[0]) ||
		secret.MatchString(input.Args[0]) {
		return sandboxExecInput{}, errInvalid
	}
	for _, value := range input.Args {
		for _, r := range value {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				return sandboxExecInput{}, errInvalid
			}
		}
	}
	return input, nil
}

func sandboxExecInputInvalid(raw json.RawMessage) bool {
	_, err := parseSandboxExecInput(raw)
	return err != nil
}

// SandboxExecFixtureTool exposes the first reviewed profile to the existing
// broker approval and worker gate. allowed rechecks the operator-owned profile
// and exact-domain task scope immediately before runner dispatch. The runner
// is the only process allowed to launch the command; there is no host fallback.
func SandboxExecFixtureTool(target string, allowed func(context.Context) bool) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        SandboxExec,
		Description: "Run one approved offline printf fixture in the task worker through artex-runner. The operator enables this reviewed profile; no shell, arbitrary executable or user environment.",
		Schema:      sandboxExecSchema(),
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("sandbox_exec requires an exact broker approval")
		},
		Run: func(ctx context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			input, err := parseSandboxExecInput(raw)
			if err != nil || allowed == nil || !allowed(ctx) {
				return actool.Result{}, errors.New("sandbox profile unavailable")
			}
			info, err := agent.CurrentSandboxRunInfo(ctx)
			if err != nil || len(info.ScopeDomains) != 1 || info.ScopeDomains[0] != target || len(info.ScopeCIDRs) != 0 {
				return actool.Result{}, errors.New("sandbox intent scope unavailable")
			}
			// The format is fixed and the user string is a single data argument.
			response, err := agent.ExecInSandbox(ctx, []string{"/usr/bin/printf", "%s", input.Args[0]}, "", input.TimeoutMS, nil)
			if err != nil {
				return actool.Result{}, errors.New("sandbox runner receipt unavailable")
			}
			if response.TimedOut || response.Truncated || !allowed(ctx) {
				return actool.Result{}, errors.New("sandbox command outcome uncertain")
			}
			if response.ExitCode < 0 || response.ExitCode > 255 {
				return actool.Result{}, errors.New("sandbox command status unavailable")
			}
			if response.ExitCode != 0 {
				return actool.Errorf(fmt.Sprintf("sandbox command exited with code %d", response.ExitCode)), nil
			}
			if response.Stdout != input.Args[0] || response.Stderr != "" {
				return actool.Result{}, errors.New("sandbox command output could not be verified")
			}
			return actool.Text(response.Stdout), nil
		},
	})
}
