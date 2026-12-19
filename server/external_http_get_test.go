package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExactExternalHTTPURL(t *testing.T) {
	for _, tc := range []struct {
		raw, target string
		allowed     bool
	}{
		{"http://lab.invalid/path?q=1", "lab.invalid", true},
		{"https://lab.invalid:8443/path", "lab.invalid", true},
		{"http://lab.invalid", "lab.invalid", false},
		{"http://sub.lab.invalid/path", "lab.invalid", false},
		{"http://LAB.invalid/path", "lab.invalid", false},
		{"http://lab.invalid@other.invalid/path", "lab.invalid", false},
		{"http://lab.invalid:0/path", "lab.invalid", false},
		{"https://lab.invalid/path#fragment", "lab.invalid", false},
		{"file://lab.invalid/path", "lab.invalid", false},
	} {
		_, err := exactExternalHTTPURL(tc.raw, tc.target)
		if (err == nil) != tc.allowed {
			t.Errorf("url %q target %q: allowed=%t err=%v", tc.raw, tc.target, tc.allowed, err)
		}
	}
}

func TestExternalHTTPReceiptRequiresCompleteSingleResponse(t *testing.T) {
	var hits, redirected atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/complete":
			_, _ = w.Write([]byte("ok"))
		case "/partial":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nabc")
			_ = conn.Close()
		case "/unframed":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nshort")
			_ = conn.Close()
		case "/redirect":
			http.Redirect(w, r, "/destination", http.StatusFound)
		case "/destination":
			redirected.Add(1)
		case "/large":
			_, _ = w.Write([]byte(strings.Repeat("x", externalHTTPBodyLimit+1)))
		}
	}))
	t.Cleanup(srv.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirect refused")
	}}
	call := func(path string, recorderErr error) (string, error) {
		rawURL := srv.URL + path
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		return readExternalHTTPReceipt(client, req, "42", rawURL,
			func() error { return recorderErr }, func(int, []byte) (string, error) { return "fixture-exchange", nil })
	}
	message, err := call("/complete", nil)
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		TaskID     string `json:"task_id"`
		Method     string `json:"method"`
		URL        string `json:"url"`
		Status     int    `json:"status"`
		Body       string `json:"body"`
		BodyBytes  int    `json:"body_bytes"`
		BodySHA256 string `json:"body_sha256"`
		ExchangeID string `json:"exchange_id"`
	}
	if err := json.Unmarshal([]byte(message), &receipt); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("ok"))
	if receipt.TaskID != "42" || receipt.Method != "GET" || receipt.URL != srv.URL+"/complete" ||
		receipt.Status != 200 || receipt.Body != "ok" || receipt.BodyBytes != 2 ||
		receipt.BodySHA256 != hex.EncodeToString(hash[:]) || receipt.ExchangeID != "fixture-exchange" {
		t.Fatalf("incomplete receipt: %+v", receipt)
	}
	for _, tc := range []struct {
		path        string
		recorderErr error
	}{
		{"/partial", nil},
		{"/unframed", nil},
		{"/redirect", nil},
		{"/large", nil},
		{"/complete", errors.New("recorder origin failed")},
	} {
		if _, err := call(tc.path, tc.recorderErr); err == nil {
			t.Errorf("%s accepted an incomplete or ambiguous response", tc.path)
		}
	}
	if redirected.Load() != 0 || hits.Load() != 6 {
		t.Fatalf("redirect followed or request repeated: hits=%d redirected=%d", hits.Load(), redirected.Load())
	}
}
