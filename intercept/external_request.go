package intercept

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ExternalRequestLimit is a veto in addition to the task's normal controls.
// An external worker with no approved URL cannot make a WebFetch request.
// Store values, not a mutable URL or a pointer into a shared worker scope.
type ExternalRequestLimit struct {
	Target string
	URL    string
}

type externalRequestKey struct{}

func WithExternalRequestLimit(ctx context.Context, limit ExternalRequestLimit) context.Context {
	return context.WithValue(ctx, externalRequestKey{}, limit)
}

func ExternalRequestLimitFromContext(ctx context.Context) (ExternalRequestLimit, bool) {
	limit, ok := ctx.Value(externalRequestKey{}).(ExternalRequestLimit)
	return limit, ok
}

// Allows requires a canonical, exact intent host and the same serialized
// URL, including escaped path, port and query. A task suffix is insufficient.
func (l ExternalRequestLimit) Allows(method string, u *url.URL) bool {
	if method != http.MethodGet || u == nil || l.Target == "" || u.Hostname() != l.Target ||
		(u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil ||
		u.Fragment != "" || !strings.HasPrefix(u.Path, "/") || strings.HasSuffix(u.Host, ":") ||
		len(l.URL) > 1024 || u.String() != l.URL {
		return false
	}
	if ip, ok := db.CanonicalInterceptIP(l.Target); ok {
		return ip == l.Target
	}
	host, err := db.ValidInterceptDomain(l.Target)
	return err == nil && host == l.Target
}

// AllowsDial applies to the recorder's upstream leg, before DNS pinning.
func (l ExternalRequestLimit) AllowsDial(addr string) bool {
	u, err := url.Parse(l.URL)
	if err != nil || !l.Allows(http.MethodGet, u) {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return addr == net.JoinHostPort(l.Target, port)
}
