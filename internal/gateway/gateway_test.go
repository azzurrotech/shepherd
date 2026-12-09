package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMatchLongestPrefixWins(t *testing.T) {
	g, err := New([]Spec{
		{Prefix: "/a/", Target: "http://127.0.0.1:1"},
		{Prefix: "/a/b/", Target: "http://127.0.0.1:2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := g.Match("/a/b/x"); !ok || r.Target.Host != "127.0.0.1:2" {
		t.Errorf("longest prefix should win, got %+v", r)
	}
	if r, ok := g.Match("/a/x"); !ok || r.Target.Host != "127.0.0.1:1" {
		t.Errorf("shorter prefix should match /a/x, got %+v", r)
	}
	if _, ok := g.Match("/c"); ok {
		t.Error("no route should not match")
	}
}

func TestInvalidTargetRejected(t *testing.T) {
	if _, err := New([]Spec{{Prefix: "/a/", Target: "not a url"}}); err == nil {
		t.Error("invalid target should fail")
	}
}

func TestProxyInjectsHeadersAndRoutes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Id", r.Header.Get("X-Request-Id"))
		_, _ = io.WriteString(w, "up:"+r.URL.Path)
	}))
	defer up.Close()

	g, err := New([]Spec{{Prefix: "/app/", Target: up.URL}})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/app/hello", nil)
	req.Header.Set("X-Request-Id", "test-rid-123")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)

	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "up:/app/hello") {
		t.Fatalf("proxy = %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Upstream-Id") != "test-rid-123" {
		t.Error("request id should be forwarded upstream")
	}
	if rec.Header().Get("X-Shepherd-Route") != "/app/" {
		t.Error("route tag header missing")
	}
}

func TestNoRouteReturns404(t *testing.T) {
	g, _ := New([]Spec{{Prefix: "/app/", Target: "http://127.0.0.1:9"}})
	req := httptest.NewRequest("GET", "/nope", nil)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", rec.Code)
	}
}

func TestUnreachableUpstreamReturns502(t *testing.T) {
	// Port 9 (discard) on localhost is reliably closed.
	g, _ := New([]Spec{{Prefix: "/app/", Target: "http://127.0.0.1:9"}})
	req := httptest.NewRequest("GET", "/app/x", nil)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("want 502, got %d", rec.Code)
	}
}
