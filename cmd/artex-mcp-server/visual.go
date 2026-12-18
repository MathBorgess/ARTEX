package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Project only associations present on this activity page. No server-supplied
// labels, instructions, URLs or other free-form text enter the Mermaid source.
func visualState(data, baseURL, taskID string) (string, error) {
	var page struct {
		Events json.RawMessage `json:"events"`
		Next   *int64          `json:"next_cursor"`
	}
	var events []struct {
		Cursor      int64 `json:"cursor"`
		Controller  int64 `json:"controller_id"`
		Intent      int64 `json:"intent_id"`
		Worker      int64 `json:"worker_id"`
		Call        int64 `json:"call_id"`
		Instruction int64 `json:"instruction_id"`
	}
	invalid := errors.New("invalid ARTEX activity page")
	if json.Unmarshal([]byte(data), &page) != nil || page.Next == nil || *page.Next < 0 || json.Unmarshal(page.Events, &events) != nil || len(events) > 100 {
		return "", invalid
	}
	type edge struct {
		Event int64  `json:"event"`
		Kind  string `json:"kind"`
		ID    int64  `json:"id"`
	}
	edges := []edge{}
	var diagram strings.Builder
	diagram.WriteString("flowchart LR\n")
	var previous int64
	for _, event := range events {
		if event.Cursor <= previous || event.Cursor > *page.Next {
			return "", invalid
		}
		if previous != 0 {
			fmt.Fprintf(&diagram, "e%d --> ", previous)
		}
		fmt.Fprintf(&diagram, "e%d[Event %d]\n", event.Cursor, event.Cursor)
		previous = event.Cursor
		for _, item := range []edge{
			{event.Cursor, "controller", event.Controller},
			{event.Cursor, "intent", event.Intent},
			{event.Cursor, "worker", event.Worker},
			{event.Cursor, "call", event.Call},
			{event.Cursor, "instruction", event.Instruction},
		} {
			if item.ID < 0 {
				return "", invalid
			}
			if item.ID == 0 {
				continue
			}
			edges = append(edges, item)
			fmt.Fprintf(&diagram, "e%d --- %s%d[%s %d]\n", item.Event, item.Kind, item.ID, item.Kind, item.ID)
		}
	}
	out, err := json.Marshal(map[string]any{
		"timeline": page.Events, "next_cursor": *page.Next, "graph": edges,
		"mermaid": diagram.String(), "panel_url": baseURL + "/function/tasks/detail?id=" + taskID,
	})
	if err != nil || len(out) > maxHTTPBodyBytes {
		return "", errors.New("visual state exceeds response limit; reduce limit")
	}
	return string(out), nil
}
