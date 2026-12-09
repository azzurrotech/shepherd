// Package gateway implements shepherd's enhancing reverse-proxy gateway.
//
// Matching requests are proxied to their configured upstream with added
// value: a request id, X-Forwarded-* headers, bounded upstream timeouts and
// JSON error responses on upstream failure. The gateway is the only path
// by which shepherd reaches an origin — combined with the firewall and rate
// limiter it forms the edge of the protected zone.
package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Spec is one route as it appears in configuration.
type Spec struct {
	Prefix string
	Target string
}

// Route is a compiled prefix → upstream mapping.
type Route struct {
	Prefix string
	Target *url.URL
}

// RouteInfo is the serialisable view of a compiled route.
type RouteInfo struct {
	Prefix string `json:"prefix"`
	Target string `json:"target"`
}

// Gateway routes matching requests to their upstream and enhances them with
// request-id, forwarding and timing headers.
type Gateway struct {
	routes []Route
}

// New compiles the route specs (longest prefix wins on overlap).
func New(specs []Spec) (*Gateway, error) {
	g := &Gateway{}
	for i, s := range specs {
		u, err := url.Parse(s.Target)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("gateway: routes[%d]: invalid target %q", i, s.Target)
		}
		g.routes = append(g.routes, Route{Prefix: s.Prefix, Target: u})
	}
	sort.SliceStable(g.routes, func(a, b int) bool { return len(g.routes[a].Prefix) > len(g.routes[b].Prefix) })
	return g, nil
}

// Match returns the longest-prefix route for path.
func (g *Gateway) Match(path string) (Route, bool) {
	for _, r := range g.routes {
		if strings.HasPrefix(path, r.Prefix) {
			return r, true
		}
	}
	var zero Route
	return zero, false
}

// Routes returns the compiled routes for display purposes.
func (g *Gateway) Routes() []RouteInfo {
	out := make([]RouteInfo, 0, len(g.routes))
	for _, r := range g.routes {
		out = append(out, RouteInfo{Prefix: r.Prefix, Target: r.Target.String()})
	}
	return out
}

// ServeHTTP proxies the request to its matched upstream.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, ok := g.Match(r.URL.Path)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "no gateway route matches this path")
		return
	}

	w.Header().Set("X-Shepherd-Route", route.Prefix)
	r.Header.Set("X-Request-Id", requestID(r))
	r.Header.Set("X-Forwarded-For", clientIP(r))
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	r.Header.Set("X-Forwarded-Proto", scheme)

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	r = r.WithContext(ctx)

	rp := httputil.NewSingleHostReverseProxy(route.Target)
	rp.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(req.Context().Err(), context.DeadlineExceeded) {
			writeJSONError(w, http.StatusGatewayTimeout, "upstream timed out")
		} else {
			writeJSONError(w, http.StatusBadGateway, "upstream unavailable")
		}
	}
	rp.ServeHTTP(w, r)
}

func requestID(r *http.Request) string {
	if v := r.Header.Get("X-Request-Id"); v != "" {
		return v
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	data, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}
