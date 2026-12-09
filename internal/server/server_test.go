package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/azzurrotech/shepherd/internal/authkeys"
	"github.com/azzurrotech/shepherd/internal/config"
)

const testSecret = "test-secret-at-least-thirty-two-bytes!!"

func newTestServer(t *testing.T, mutate func(*config.Config), openAPIPath string) (*Server, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Secret = testSecret
	if mutate != nil {
		mutate(cfg)
	}
	srv, err := New(cfg, openAPIPath)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	key, _, err := authkeys.NewManager(testSecret).Issue([]string{authkeys.ScopeAdmin}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return srv, key
}

type testReq struct {
	method string
	path   string
	body   any
	key    string
}

func do(t *testing.T, h http.Handler, req testReq) (int, map[string]any, *httptest.ResponseRecorder) {
	t.Helper()
	var buf bytes.Buffer
	if req.body != nil {
		if err := json.NewEncoder(&buf).Encode(req.body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(req.method, req.path, bytes.NewReader(buf.Bytes()))
	if req.key != "" {
		r.Header.Set("Authorization", "Bearer "+req.key)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	var out map[string]any
	if rec.Body.Len() > 0 && strings.Contains(rec.Header().Get("Content-Type"), "json") {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec.Code, out, rec
}

func TestHealthzIsPublic(t *testing.T) {
	srv, _ := newTestServer(t, nil, "")
	code, out, _ := do(t, srv.Handler(), testReq{method: "GET", path: "/healthz"})
	if code != 200 || out["status"] != "ok" {
		t.Fatalf("healthz = %d %v", code, out)
	}
}

func TestAPIRequiresAdminKey(t *testing.T) {
	srv, admin := newTestServer(t, nil, "")

	code, _, _ := do(t, srv.Handler(), testReq{method: "GET", path: "/api/v1/keys"})
	if code != 401 {
		t.Errorf("no key should be 401, got %d", code)
	}

	userKey, _, _ := authkeys.NewManager(testSecret).Issue([]string{"viewer"}, time.Hour)
	code, _, _ = do(t, srv.Handler(), testReq{method: "GET", path: "/api/v1/keys", key: userKey})
	if code != 403 {
		t.Errorf("non-admin scope should be 403, got %d", code)
	}

	var out map[string]any
	code, out, _ = do(t, srv.Handler(), testReq{method: "GET", path: "/api/v1/keys", key: admin})
	if code != 200 || out["keys"] == nil {
		t.Errorf("admin list should be 200, got %d %v", code, out)
	}
}

func TestIssueBlockDeleteKeyFlow(t *testing.T) {
	srv, admin := newTestServer(t, nil, "")

	code, out, _ := do(t, srv.Handler(), testReq{
		method: "POST", path: "/api/v1/keys", key: admin,
		body: map[string]any{"scopes": []string{"admin"}, "ttl_hours": 1},
	})
	if code != 201 {
		t.Fatalf("issue = %d %v", code, out)
	}
	keyStr := out["key"].(string)
	meta := out["meta"].(map[string]any)
	id := meta["id"].(string)

	code, _, _ = do(t, srv.Handler(), testReq{method: "POST", path: "/api/v1/keys/" + id + "/block", key: admin})
	if code != 200 {
		t.Fatalf("block = %d", code)
	}
	if _, err := srv.keys.Verify(keyStr); !errors.Is(err, authkeys.ErrBlocked) {
		t.Errorf("blocked key should fail verify with ErrBlocked, got %v", err)
	}

	code, _, _ = do(t, srv.Handler(), testReq{method: "DELETE", path: "/api/v1/keys/" + id, key: admin})
	if code != 204 {
		t.Fatalf("delete = %d", code)
	}
}

func TestIssueKeyRejectsBadScope(t *testing.T) {
	srv, admin := newTestServer(t, nil, "")
	code, _, _ := do(t, srv.Handler(), testReq{
		method: "POST", path: "/api/v1/keys", key: admin,
		body: map[string]any{"scopes": []string{"bad scope!"}},
	})
	if code != 400 {
		t.Fatalf("bad scope should be 400, got %d", code)
	}
}

func TestMagicLinkEndToEnd(t *testing.T) {
	srv, admin := newTestServer(t, nil, "")
	code, out, _ := do(t, srv.Handler(), testReq{
		method: "POST", path: "/api/v1/magic-links", key: admin,
		body: map[string]any{"path": "/welcome"},
	})
	if code != 201 {
		t.Fatalf("issue link = %d %v", code, out)
	}
	linkURL := out["link"].(map[string]any)["url"].(string)

	code, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: linkURL})
	if code != 302 || rec.Header().Get("Location") != "/welcome" {
		t.Fatalf("consume = %d loc=%q, want 302 /welcome", code, rec.Header().Get("Location"))
	}
	code, _, _ = do(t, srv.Handler(), testReq{method: "GET", path: linkURL})
	if code != 410 {
		t.Fatalf("second consume should be 410 Gone, got %d", code)
	}
}

func TestFirewallDenyBlocksAll(t *testing.T) {
	srv, _ := newTestServer(t, func(c *config.Config) { c.Firewall.DefaultAction = "deny" }, "")
	code, _, _ := do(t, srv.Handler(), testReq{method: "GET", path: "/healthz"})
	if code != 403 {
		t.Fatalf("default-deny should block healthz, got %d", code)
	}
}

func TestRateLimitReturns429(t *testing.T) {
	srv, _ := newTestServer(t, func(c *config.Config) {
		c.RateLimit.RequestsPerMinute = 60
		c.RateLimit.Burst = 1
	}, "")
	code, _, _ := do(t, srv.Handler(), testReq{method: "GET", path: "/healthz"})
	if code != 200 {
		t.Fatalf("first request should pass, got %d", code)
	}
	code, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: "/healthz"})
	if code != 429 {
		t.Fatalf("second request should be 429, got %d", code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 should carry Retry-After")
	}
}

func TestOpenAPIServed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "openapi.json")
	if err := os.WriteFile(path, []byte(`{"openapi":"3.0.3","info":{"title":"t"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	srv, _ := newTestServer(t, nil, path)
	code, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: "/openapi.json"})
	if code != 200 || !strings.Contains(rec.Body.String(), `"openapi"`) {
		t.Fatalf("openapi = %d", code)
	}

	srv2, _ := newTestServer(t, nil, "")
	code, _, _ = do(t, srv2.Handler(), testReq{method: "GET", path: "/openapi.json"})
	if code != 404 {
		t.Fatalf("missing openapi should be 404, got %d", code)
	}
}

func TestDashboardAnd404(t *testing.T) {
	srv, _ := newTestServer(t, nil, "")
	code, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: "/"})
	if code != 200 || !strings.Contains(rec.Body.String(), "shepherd") {
		t.Fatalf("dashboard = %d", code)
	}
	code, _, _ = do(t, srv.Handler(), testReq{method: "GET", path: "/definitely-not-a-route"})
	if code != 404 {
		t.Fatalf("unknown path should be 404, got %d", code)
	}
}

func TestSecurityHeadersPresent(t *testing.T) {
	srv, _ := newTestServer(t, nil, "")
	_, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: "/healthz"})
	h := rec.Header()
	if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("Referrer-Policy") != "no-referrer" || h.Get("Content-Security-Policy") == "" {
		t.Errorf("security headers missing: %v", h)
	}
}

func TestGatewayProxiesToUpstream(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Saw", r.Header.Get("X-Request-Id"))
		_, _ = io.WriteString(w, "hello from upstream: "+r.URL.Path)
	}))
	defer up.Close()

	srv, _ := newTestServer(t, func(c *config.Config) {
		c.ProxyRoutes = append(c.ProxyRoutes, config.ProxyRoute{Prefix: "/app/", Target: up.URL})
	}, "")

	code, _, rec := do(t, srv.Handler(), testReq{method: "GET", path: "/app/hello"})
	if code != 200 {
		t.Fatalf("proxy = %d body=%s", code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "hello from upstream: /app/hello") {
		t.Errorf("unexpected upstream body: %s", rec.Body.String())
	}
	if rec.Header().Get("X-Upstream-Saw") == "" || rec.Header().Get("X-Shepherd-Route") != "/app/" {
		t.Errorf("gateway headers missing: %v", rec.Header())
	}
}

func TestLoggingDoesNotLeakSecrets(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	srv, admin := newTestServer(t, nil, "")
	do(t, srv.Handler(), testReq{method: "GET", path: "/healthz?token=super-secret-magic-token", key: admin})

	logged := buf.String()
	if strings.Contains(logged, "Bearer") || strings.Contains(logged, admin) || strings.Contains(logged, "super-secret-magic-token") {
		t.Errorf("log line leaked secrets: %s", logged)
	}
}
