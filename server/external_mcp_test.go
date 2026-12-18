package server

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestExternalMCPToolSelection(t *testing.T) {
	found := []actool.CoreTool{
		stubCoreTool("mcp__bughunter__bughunter_recon", "composite"),
		stubCoreTool("mcp__bughunter__bughunter_get_finding", "single tool"),
	}
	for _, tc := range []struct{ setting, want string }{
		{"", ""},
		{"mcp__unknown__tool", ""},
		{"mcp__bughunter__bughunter_get_finding", "mcp__bughunter__bughunter_get_finding"},
	} {
		got := filterExternalMCPTools(found, externalMCPAllow(tc.setting))
		if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0].Name() != tc.want) {
			t.Fatalf("setting %q exposed %+v", tc.setting, got)
		}
	}
}
