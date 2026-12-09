// Package server wires shepherd's components into an HTTP service:
// security headers → firewall → rate limiter → auth → routes.
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/azzurrotech/shepherd/internal/authkeys"
	"github.com/azzurrotech/shepherd/internal/config"
	"github.com/azzurrotech/shepherd/internal/firewall"
	"github.com/azzurrotech/shepherd/internal/gateway"
	"github.com/azzurrotech/shepherd/internal/magiclink"
	"github.com/azzurrotech/shepherd/internal/ratelimit"
	"github.com/azzurrotech/shepherd/internal/ui"
	"github.com/azzurrotech/shepherd/internal/version"
)

var scopeRE = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// Server is the fully-wired shepherd HTTP service.
type Server struct {
	cfg     *config.Config
	keys    *authkeys.Manager
	links   *magiclink.Issuer
	fw      *firewall.Firewall
	limiter *ratelimit.Limiter
	gate    *gateway.Gateway
	openapi []byte
	started time.Time
}

// New builds a Server from validated configuration. openAPIPath is the path
// to the OpenAPI document served at /openapi.json ("" disables it).
func New(cfg *config.Config, openAPIPath string) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	specs := make([]firewall.Spec, 0, len(cfg.Firewall.Rules))
	for _, r := range cfg.Firewall.Rules {
		specs = append(specs, firewall.Spec{Action: r.Action, Network: r.Network, Comment: r.Comment})
	}
	fw, err := firewall.New(cfg.Firewall.DefaultAction, specs)
	if err != nil {
		return nil, err
	}
	gspecs := make([]gateway.Spec, 0, len(cfg.ProxyRoutes))
	for _, r := range cfg.ProxyRoutes {
		gspecs = append(gspecs, gateway.Spec{Prefix: r.Prefix, Target: r.Target})
	}
	gate, err := gateway.New(gspecs)
	if err != nil {
		return nil, err
	}
	var openapi []byte
	if openAPIPath != "" {
		openapi, _ = os.ReadFile(openAPIPath) // optional; 404 when absent
	}
	return &Server{
		cfg:     cfg,
		keys:    authkeys.NewManager(cfg.Secret),
		links:   magiclink.NewIssuer(cfg.Secret),
		fw:      fw,
		limiter: ratelimit.New(cfg.RateLimit.RequestsPerMinute, cfg.RateLimit.Burst),
		gate:    gate,
		openapi: openapi,
		started: time.Now(),
	}, nil
}

// Handler returns the fully-middleware-wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /openapi.json", s.handleOpenAPI)
	mux.HandleFunc("GET /magic", s.handleMagicConsume)

	staticSub, err := fs.Sub(ui.FS, "static")
	if err != nil {
		panic(err) // embedded asset; cannot fail at runtime
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))

	mux.HandleFunc("GET /api/v1/status", s.requireAdmin(s.handleStatus))
	mux.HandleFunc("POST /api/v1/keys", s.requireAdmin(s.handleIssueKey))
	mux.HandleFunc("GET /api/v1/keys", s.requireAdmin(s.handleListKeys))
	mux.HandleFunc("POST /api/v1/keys/{id}/block", s.requireAdmin(s.handleBlockKey))
	mux.HandleFunc("DELETE /api/v1/keys/{id}", s.requireAdmin(s.handleDeleteKey))
	mux.HandleFunc("POST /api/v1/magic-links", s.requireAdmin(s.handleIssueLink))
	mux.HandleFunc("GET /api/v1/magic-links", s.requireAdmin(s.handleListLinks))

	// Enhancing reverse-proxy gateway routes.
	for _, rt := range s.gate.Routes() {
		prefix := rt.Prefix
		mux.Handle(prefix, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.gate.ServeHTTP(w, r)
		}))
	}
	// The dashboard lives at exactly "/". It is dispatched outside the mux:
	// in Go 1.22+ a method-less subtree pattern (e.g. a gateway prefix)
	// conflicts with a "GET /" pattern, so the root page gets its own
	// explicit check instead of a mux route.
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			s.handleUI(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})

	var h http.Handler = root
	h = s.withRateLimit(h)
	h = s.withFirewall(h)
	h = s.withSecurityHeaders(h)
	return s.withLogging(h)
}

// --- middleware -----------------------------------------------------------

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		code := http.StatusOK
		wrapped := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(wrapped, r)
		if wrapped.status != 0 {
			code = wrapped.status
		}
		// NOTE: path only — never log the query string (magic-link tokens
		// and signatures live there) nor any header (Authorization).
		log.Printf("%s %s %d %s ip=%s", r.Method, r.URL.Path, code, time.Since(start).Round(time.Millisecond), peerIP(r))
	})
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	csp := s.cfg.SecurityHeaders.CSP
	if csp == "" {
		csp = "default-src 'self'; frame-ancestors 'none'"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		if s.cfg.SecurityHeaders.StrictTransport {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withFirewall(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.fw.Allow(peerIP(r)) {
			writeJSONError(w, http.StatusForbidden, "request blocked by firewall")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.Allow(s.rateKey(r)) {
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateKey(r *http.Request) string {
	if s.cfg.RateLimit.KeyedBy == config.KeyedByAuth {
		if auth := r.Header.Get("Authorization"); auth != "" {
			sum := sha256.Sum256([]byte(auth))
			return "key:" + hex.EncodeToString(sum[:8])
		}
	}
	return "ip:" + peerIP(r).String()
}

// requireAdmin enforces a bearer access key carrying the admin scope.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(auth, prefix) {
			writeJSONError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		claims, err := s.keys.Verify(strings.TrimPrefix(auth, prefix))
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "invalid access key: "+err.Error())
			return
		}
		if !claims.HasScope(authkeys.ScopeAdmin) {
			writeJSONError(w, http.StatusForbidden, "admin scope required")
			return
		}
		next(w, r)
	}
}

// --- handlers -------------------------------------------------------------

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": version.Version})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	if len(s.openapi) == 0 {
		writeJSONError(w, http.StatusNotFound, "openapi document not configured")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(s.openapi)
}

func (s *Server) handleMagicConsume(w http.ResponseWriter, r *http.Request) {
	path, err := s.links.Consume(r.URL.Query())
	switch {
	case errors.Is(err, magiclink.ErrAlreadyUsed), errors.Is(err, magiclink.ErrExpired):
		writeJSONError(w, http.StatusGone, err.Error())
	case err != nil:
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		http.Redirect(w, r, path, http.StatusFound)
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if err := ui.Render(w, ui.Data{Version: version.Version}); err != nil {
		log.Printf("ui render: %v", err)
	}
}

type statusPayload struct {
	Version       string              `json:"version"`
	UptimeSeconds int64               `json:"uptime_seconds"`
	Keys          keyStats            `json:"keys"`
	Links         linkStats           `json:"links"`
	RateLimit     rateLimitStatus     `json:"rate_limit"`
	Firewall      firewallStatus      `json:"firewall"`
	Routes        []gateway.RouteInfo `json:"routes"`
}

type keyStats struct {
	Total   int `json:"total"`
	Blocked int `json:"blocked"`
}

type linkStats struct {
	Total int `json:"total"`
	Used  int `json:"used"`
}

type rateLimitStatus struct {
	RequestsPerMinute int `json:"requests_per_minute"`
	Burst             int `json:"burst"`
	TrackedClients    int `json:"tracked_clients"`
}

type firewallStatus struct {
	DefaultAction string              `json:"default_action"`
	Rules         []firewall.RuleInfo `json:"rules"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	keys := s.keys.List()
	blocked := 0
	for _, k := range keys {
		if k.Blocked {
			blocked++
		}
	}
	totalLinks, usedLinks := s.links.Counts()
	writeJSON(w, http.StatusOK, statusPayload{
		Version:       version.Version,
		UptimeSeconds: int64(time.Since(s.started).Seconds()),
		Keys:          keyStats{Total: len(keys), Blocked: blocked},
		Links:         linkStats{Total: totalLinks, Used: usedLinks},
		RateLimit: rateLimitStatus{
			RequestsPerMinute: s.cfg.RateLimit.RequestsPerMinute,
			Burst:             s.cfg.RateLimit.Burst,
			TrackedClients:    s.limiter.Tracked(),
		},
		Firewall: firewallStatus{DefaultAction: string(s.fw.DefaultAction()), Rules: s.fw.Rules()},
		Routes:   s.gate.Routes(),
	})
}

func (s *Server) handleIssueKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scopes   *[]string `json:"scopes"`
		TTLHours int       `json:"ttl_hours"`
		NoExpiry bool      `json:"no_expiry"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	scopes := []string{authkeys.ScopeAdmin}
	if body.Scopes != nil && len(*body.Scopes) > 0 {
		scopes = *body.Scopes
	}
	for _, sc := range scopes {
		sc = strings.ToLower(strings.TrimSpace(sc))
		if !scopeRE.MatchString(sc) {
			writeJSONError(w, http.StatusBadRequest, "invalid scope: "+sc)
			return
		}
	}
	var ttl time.Duration
	switch {
	case body.NoExpiry:
		ttl = 0
	case body.TTLHours > 0:
		ttl = time.Duration(body.TTLHours) * time.Hour
	default:
		ttl = time.Duration(s.cfg.Keys.DefaultTTLHours) * time.Hour
	}
	key, meta, err := s.keys.Issue(scopes, ttl)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "meta": meta})
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": s.keys.List()})
}

func (s *Server) handleBlockKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.keys.Block(id); err != nil {
		writeJSONError(w, http.StatusNotFound, "unknown key id")
		return
	}
	meta, _ := s.keys.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"meta": meta})
}

func (s *Server) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	if err := s.keys.Remove(r.PathValue("id")); err != nil {
		writeJSONError(w, http.StatusNotFound, "unknown key id")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleIssueLink(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Path       string `json:"path"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if !magiclink.ValidPath(body.Path) {
		writeJSONError(w, http.StatusBadRequest, "path must be an absolute path (e.g. /welcome)")
		return
	}
	ttl := time.Duration(body.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = time.Duration(s.cfg.MagicLinks.TTLSeconds) * time.Second
	}
	link, err := s.links.Issue(body.Path, ttl)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"link": link})
}

func (s *Server) handleListLinks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"links": s.links.List()})
}

// --- helpers --------------------------------------------------------------

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encoding error")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func peerIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return net.ParseIP(strings.TrimSpace(r.RemoteAddr))
	}
	return net.ParseIP(host)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
