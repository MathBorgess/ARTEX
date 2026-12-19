package external

import (
	"bytes"
	"encoding/json"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// HTTPGet is a broker-owned, read-only network capability. Its input has no
// headers, method override, body, redirect option or proxy override: those
// choices are fixed by the platform for each approved call.
const HTTPGet = "http_get"

const HTTPGetDescription = "Fetch one exact HTTP(S) URL with GET through the task recorder after operator approval. Redirects and incomplete responses are refused. Returns a bounded complete body and transport receipt."

func HTTPGetSchema() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"url": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048,
				"description": "Absolute HTTP(S) URL on this worker intent's exact target host."},
		},
		"required": []string{"url"},
	}
}

func HTTPGetBound(row *db.Tool) bool {
	if row == nil || row.Key != HTTPGet || !row.System || row.Kind != "builtin" ||
		row.Deferred || !row.Enabled || !slices.Contains(row.Agents, "worker") ||
		row.Description != HTTPGetDescription {
		return false
	}
	var actual any
	if json.Unmarshal(row.Schema, &actual) != nil {
		return false
	}
	got, err := json.Marshal(actual)
	if err != nil {
		return false
	}
	want, err := json.Marshal(HTTPGetSchema())
	return err == nil && bytes.Equal(got, want)
}
