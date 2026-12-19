package server

import "testing"

func TestExternalSandboxExecProfileConfigFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"", false},
		{"fixture_printf", true},
		{"/bin/sh", false},
		{"fixture_printf,/bin/sh", false},
		{"fixture_printf ", false},
	} {
		t.Setenv(externalSandboxExecProfilesEnv, tc.value)
		if got := externalSandboxExecProfileEnabled(); got != tc.want {
			t.Fatalf("profile setting %q: enabled=%v", tc.value, got)
		}
	}
}
