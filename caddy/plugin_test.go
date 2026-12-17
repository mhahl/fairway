package fairway

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestValidateCentralURL(t *testing.T) {
	cases := []struct {
		url      string
		insecure bool
		wantErr  bool
	}{
		{"https://fairway.example.com", false, false},
		{"http://127.0.0.1:5000", false, false},
		{"http://10.0.0.5:5000", false, false},
		{"http://172.16.5.10:5000", false, false},
		{"http://192.168.1.50:5000", false, false},
		{"http://100.100.1.5:5000", false, false},
		{"http://[fd00::1]:5000", false, false},
		{"http://localhost:5000", false, false},
		{"http://fairway-central:5000", false, false},
		{"http://8.8.8.8:5000", false, true},
		{"http://fairway.example.com", false, true},
		{"http://fairway.example.com", true, false},
		{"ftp://fairway.example.com", false, true},
		{"https://", false, true},
		{"https:///api/v1/sync", false, true},
		{"http://", true, true},
		{"", false, true},
	}

	for _, tc := range cases {
		err := ValidateCentralURL(tc.url, tc.insecure)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateCentralURL(%q, %v) err=%v, wantErr=%v", tc.url, tc.insecure, err, tc.wantErr)
		}
	}
}

func TestResolveClientIPAntiSpoofing(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag:              "v1-test",
		TrustedProxies:    []string{"173.245.48.0/20", "10.0.0.0/8"},
		CloudflareProxies: []string{"173.245.48.0/20"},
	})

	// 1. Untrusted peer tries to spoof CF-Connecting-IP and X-Forwarded-For -> MUST be ignored
	r1 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r1.RemoteAddr = "203.0.113.50:44321"
	r1.Header.Set("CF-Connecting-IP", "1.2.3.4")
	r1.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := resolveClientIP(r1, state); got != netip.MustParseAddr("203.0.113.50") {
		t.Fatalf("untrusted peer spoofed IP: got %v, want 203.0.113.50", got)
	}

	// 2. Trusted Cloudflare peer with CF-Connecting-IP -> returns CF-Connecting-IP
	r2 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r2.RemoteAddr = "173.245.48.10:12345"
	r2.Header.Set("CF-Connecting-IP", "198.51.100.77")
	r2.Header.Set("X-Forwarded-For", "9.9.9.9, 173.245.48.10")
	if got := resolveClientIP(r2, state); got != netip.MustParseAddr("198.51.100.77") {
		t.Fatalf("CF-Connecting-IP failed: got %v, want 198.51.100.77", got)
	}

	// 2b. Non-CF trusted proxy (e.g. ALB/nginx) MUST NOT trust spoofed CF-Connecting-IP
	r2b := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r2b.RemoteAddr = "10.0.0.5:8080"
	r2b.Header.Set("CF-Connecting-IP", "127.0.0.1")
	r2b.Header.Set("X-Forwarded-For", "198.51.100.88")
	if got := resolveClientIP(r2b, state); got != netip.MustParseAddr("198.51.100.88") {
		t.Fatalf("non-CF trusted proxy trusted CF-Connecting-IP: got %v, want 198.51.100.88", got)
	}

	// 3. Trusted proxy with multi-hop X-Forwarded-For -> right-to-left skipping trusted proxies
	r3 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3.RemoteAddr = "10.0.0.5:8080"
	r3.Header.Set("X-Forwarded-For", "8.8.8.8, 198.51.100.42, 173.245.49.1")
	if got := resolveClientIP(r3, state); got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("XFF right-to-left failed: got %v, want 198.51.100.42", got)
	}

	// 3b. Multiple X-Forwarded-For headers -> reads last header to first (spoofed first header ignored)
	r3b := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3b.RemoteAddr = "10.0.0.5:8080"
	r3b.Header.Add("X-Forwarded-For", "1.2.3.4")
	r3b.Header.Add("X-Forwarded-For", "198.51.100.42")
	if got := resolveClientIP(r3b, state); got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("multi-XFF spoofed first header: got %v, want 198.51.100.42", got)
	}

	// 3c. Multiple X-Forwarded-For headers across trusted hop -> walks into earlier header
	r3c := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3c.RemoteAddr = "10.0.0.5:8080"
	r3c.Header.Add("X-Forwarded-For", "9.9.9.9, 198.51.100.55")
	r3c.Header.Add("X-Forwarded-For", "10.0.0.2")
	if got := resolveClientIP(r3c, state); got != netip.MustParseAddr("198.51.100.55") {
		t.Fatalf("multi-XFF across trusted hop failed: got %v, want 198.51.100.55", got)
	}

	// 3d. Malformed token in XFF halts walk and returns last valid IP (does not continue to spoofed left IP)
	r3d := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3d.RemoteAddr = "10.0.0.5:8080"
	r3d.Header.Set("X-Forwarded-For", "127.0.0.1, garbage, 10.0.0.2")
	if got := resolveClientIP(r3d, state); got != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("malformed XFF token should stop at last valid IP: got %v, want 10.0.0.2", got)
	}

	// 3e. Malformed rightmost token in XFF returns peerIP
	r3e := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3e.RemoteAddr = "10.0.0.5:8080"
	r3e.Header.Set("X-Forwarded-For", "127.0.0.1, not-an-ip")
	if got := resolveClientIP(r3e, state); got != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("malformed rightmost XFF token should return peerIP: got %v, want 10.0.0.5", got)
	}

	// 3f. IPv6 zone IDs are stripped so they cannot evade ban lookups
	r3f := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3f.RemoteAddr = "[fe80::1%eth0]:443"
	gotV6 := resolveClientIP(r3f, state)
	if gotV6 != netip.MustParseAddr("fe80::1") || gotV6.Zone() != "" {
		t.Fatalf("expected zone-stripped fe80::1, got %v (zone=%q)", gotV6, gotV6.Zone())
	}

	// 4. Caddy built-in ClientIPVarKey takes precedence when different from peer
	r4 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r4.RemoteAddr = "10.0.0.5:8080"
	ctx := context.WithValue(r4.Context(), caddyhttp.VarsCtxKey, map[string]any{
		caddyhttp.ClientIPVarKey: "198.51.100.99",
	})
	r4 = r4.WithContext(ctx)
	if got := resolveClientIP(r4, state); got != netip.MustParseAddr("198.51.100.99") {
		t.Fatalf("Caddy ClientIPVarKey failed: got %v, want 198.51.100.99", got)
	}
}

func TestDoubleEncodedTraversalAndExcludeHosts(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-rules",
		URLRules: []URLRulePayload{
			{
				ID:           "rule_env_probe",
				Name:         "Dotenv Probe",
				Target:       "path",
				MatchType:    "prefix",
				Patterns:     []string{"/.env", "/.git/"},
				ExcludeHosts: []string{"internal.example.com"},
				Action:       "instant_ban",
			},
			{
				ID:        "rule_path_traversal",
				Name:      "Traversal",
				Target:    "path_and_query",
				MatchType: "contains_ci",
				Patterns:  []string{"../", "/etc/passwd"},
				Action:    "instant_ban",
			},
			{
				ID:        "rule_sqli",
				Name:      "SQLi",
				Target:    "query",
				MatchType: "regex",
				Patterns:  []string{`(?i)union\s+select`},
				Action:    "block_and_count",
			},
		},
	})

	// Double-encoded path traversal resolving to /.env: /%252e%252e/%252eenv
	reqDouble := httptest.NewRequest(http.MethodGet, "https://app.example.com/%252e%252e/%252eenv", nil)
	rule, ok := state.MatchURLRule(reqDouble)
	if !ok || rule.ID != "rule_env_probe" {
		t.Fatalf("expected rule_env_probe on double-encoded path, got ok=%v id=%q", ok, rule.ID)
	}

	// Path clean collapse: /foo/../.env
	reqClean := httptest.NewRequest(http.MethodGet, "https://app.example.com/foo/../.env", nil)
	rule, ok = state.MatchURLRule(reqClean)
	if !ok || rule.ID != "rule_env_probe" {
		t.Fatalf("expected rule_env_probe on /foo/../.env, got ok=%v id=%q", ok, rule.ID)
	}

	// Windows-style backslash traversal collapses via cleanURLPath
	reqBackslash := httptest.NewRequest(http.MethodGet, "https://app.example.com/placeholder", nil)
	reqBackslash.URL.Path = `/foo\..\.env`
	reqBackslash.URL.RawPath = `/foo\..\.env`
	rule, ok = state.MatchURLRule(reqBackslash)
	if !ok || rule.ID != "rule_env_probe" {
		t.Fatalf("expected rule_env_probe on backslash traversal, got ok=%v id=%q", ok, rule.ID)
	}

	// IPv6 host normalization strips brackets and optional port
	if got := normalizeHost("[::1]:8443"); got != "::1" {
		t.Fatalf("normalizeHost([::1]:8443) = %q, want ::1", got)
	}
	if got := normalizeHost("[::1]"); got != "::1" {
		t.Fatalf("normalizeHost([::1]) = %q, want ::1", got)
	}

	// Trailing slash preserved for /.git/
	reqGit := httptest.NewRequest(http.MethodGet, "https://app.example.com/.git/config", nil)
	rule, ok = state.MatchURLRule(reqGit)
	if !ok || rule.ID != "rule_env_probe" {
		t.Fatalf("expected rule_env_probe on /.git/config, got ok=%v id=%q", ok, rule.ID)
	}

	// Malformed %ZZ literal does not break decoding of following %2eenv
	reqMalformed := httptest.NewRequest(http.MethodGet, "https://app.example.com/placeholder", nil)
	reqMalformed.URL.Path = "/%ZZ/../.env"
	reqMalformed.URL.RawPath = "/%ZZ/%2e%2e/%2eenv"
	rule, ok = state.MatchURLRule(reqMalformed)
	if !ok {
		t.Fatalf("expected rule match despite malformed %%ZZ literal")
	}

	// exclude_hosts with port stripping and case insensitivity
	reqExcluded := httptest.NewRequest(http.MethodGet, "https://INTERNAL.example.com:8443/.env", nil)
	if r, matched := state.MatchURLRule(reqExcluded); matched {
		t.Fatalf("expected exclude_hosts to skip rule, matched %q", r.ID)
	}

	// Double-encoded query SQLi
	reqSQLi := httptest.NewRequest(http.MethodGet, "https://app.example.com/search?q=1%2520UNION%2520SELECT%25201", nil)
	rule, ok = state.MatchURLRule(reqSQLi)
	if !ok || rule.ID != "rule_sqli" {
		t.Fatalf("expected rule_sqli on double-encoded query, got ok=%v id=%q", ok, rule.ID)
	}
}

func TestMiddlewarePipelineACMEAllowlistAndConcurrentSwap(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:   "html",
			BlockStatus: 403,
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	initial := BuildMatcherState(SyncPayload{
		ETag:      "v1",
		Allowlist: []string{"192.0.2.10/32"},
		Decisions: DecisionsPayload{
			IPs:   []string{"198.51.100.50"},
			CIDRs: []string{"203.0.113.0/24"},
		},
		URLRules: []URLRulePayload{
			{
				ID:        "rule_env",
				Name:      "Secret Internal Rule Name",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env"},
				Action:    "instant_ban",
			},
		},
	})
	app.state.Store(initial)

	m := &Middleware{app: app}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		return nil
	})

	// 1. Banned IP gets HTML blockpage when Accept: text/html, without leaking rule name
	recHTML := httptest.NewRecorder()
	reqHTML := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqHTML.RemoteAddr = "198.51.100.50:1234"
	reqHTML.Header.Set("Accept", "text/html,application/xhtml+xml")
	if err := m.ServeHTTP(recHTML, reqHTML, next); err != nil {
		t.Fatal(err)
	}
	if recHTML.Code != 403 || !strings.Contains(recHTML.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 403 HTML blockpage, got %d %s", recHTML.Code, recHTML.Header().Get("Content-Type"))
	}
	if !strings.Contains(recHTML.Body.String(), "fw-") || strings.Contains(recHTML.Body.String(), "Secret Internal Rule Name") {
		t.Fatalf("unexpected blockpage body: %s", recHTML.Body.String())
	}

	// 2. API client gets JSON block response
	recJSON := httptest.NewRecorder()
	reqJSON := httptest.NewRequest(http.MethodGet, "https://example.com/.env", nil)
	reqJSON.RemoteAddr = "198.51.100.77:1234"
	reqJSON.Header.Set("Accept", "application/json")
	if err := m.ServeHTTP(recJSON, reqJSON, next); err != nil {
		t.Fatal(err)
	}
	if recJSON.Code != 403 || !strings.Contains(recJSON.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected 403 JSON blockpage, got %d", recJSON.Code)
	}
	var j map[string]string
	if err := json.Unmarshal(recJSON.Body.Bytes(), &j); err != nil || !strings.HasPrefix(j["ref"], "fw-") {
		t.Fatalf("invalid JSON block body: %s", recJSON.Body.String())
	}

	// 3. ACME HTTP-01 challenge ALWAYS bypasses even from banned IP
	recACME := httptest.NewRecorder()
	reqACME := httptest.NewRequest(http.MethodGet, "https://example.com/.well-known/acme-challenge/abc123", nil)
	reqACME.RemoteAddr = "198.51.100.50:1234"
	if err := m.ServeHTTP(recACME, reqACME, next); err != nil {
		t.Fatal(err)
	}
	if recACME.Code != 201 {
		t.Fatalf("ACME challenge was not exempted, got %d", recACME.Code)
	}

	// 4. Allowlisted IP bypasses URL rules too
	recAllow := httptest.NewRecorder()
	reqAllow := httptest.NewRequest(http.MethodGet, "https://example.com/.env", nil)
	reqAllow.RemoteAddr = "192.0.2.10:5555"
	if err := m.ServeHTTP(recAllow, reqAllow, next); err != nil {
		t.Fatal(err)
	}
	if recAllow.Code != 201 {
		t.Fatalf("allowlisted IP should pass, got %d", recAllow.Code)
	}

	// 5. Concurrent atomic.Pointer state swap under parallel requests (-race verification)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if id == 0 && i%10 == 0 {
					app.state.Store(BuildMatcherState(SyncPayload{
						ETag: "v-swap",
						Decisions: DecisionsPayload{
							IPs: []string{"198.51.100.50"},
						},
					}))
				}
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "https://example.com/hello", nil)
				req.RemoteAddr = "198.51.100.99:9000"
				_ = m.ServeHTTP(rec, req, next)
			}
		}(g)
	}
	wg.Wait()
}

func TestEnrollSyncRotateAndFailOpen(t *testing.T) {
	var mode atomic.Int32 // 0=normal, 1=rotate(401), 2=revoked(403)
	var syncCalls atomic.Int32
	var receivedEvents atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes/enroll":
			w.Header().Set("Content-Type", "application/json")
			key := "sk_node_first"
			if mode.Load() == 1 {
				key = "sk_node_rotated"
			}
			_ = json.NewEncoder(w).Encode(enrollResponse{
				NodeID: "nd_test123",
				APIKey: key,
				Status: "active",
			})
		case "/api/v1/sync":
			syncCalls.Add(1)
			m := mode.Load()
			auth := r.Header.Get("Authorization")
			if m == 1 && auth == "Bearer sk_node_first" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if m == 2 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":"revoked"}`))
				return
			}
			payload := SyncPayload{
				ETag: "v1-mock",
				Decisions: DecisionsPayload{
					IPs: []string{"198.51.100.200"},
				},
			}
			if r.Header.Get("If-None-Match") == `"v1-mock"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			_ = json.NewEncoder(gz).Encode(payload)
			_ = gz.Close()
		case "/api/v1/events":
			var reader io.Reader = r.Body
			if r.Header.Get("Content-Encoding") == "gzip" {
				gz, err := gzip.NewReader(r.Body)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				defer gz.Close()
				reader = gz
			}
			var body struct {
				Events []AccessEvent `json:"events"`
			}
			if err := json.NewDecoder(reader).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			receivedEvents.Add(int32(len(body.Events)))
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			EnrollToken:       "enr_test",
			NodeName:          "edge-unit",
			SyncInterval:      50 * time.Millisecond,
			FlushInterval:     50 * time.Millisecond,
			BlockMode:         "html",
			BlockStatus:       403,
			AllowInsecureHTTP: true,
		},
		dataDir:      dataDir,
		caddyVersion: "v2.9.1",
		httpClient:   srv.Client(),
		eventsCh:     make(chan AccessEvent, eventQueueCapacity),
		ctx:          ctx,
		cancel:       cancel,
	}
	app.ensureStarted()

	// Wait for enrollment and initial sync
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st := app.state.Load(); st != nil && st.IsBanned(netip.MustParseAddr("198.51.100.200")) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := app.state.Load(); st == nil || !st.IsBanned(netip.MustParseAddr("198.51.100.200")) {
		t.Fatal("expected node to enroll and sync banned IP")
	}

	// Verify credentials file permissions (0600)
	credFile := filepath.Join(dataDir, "fairway", "credentials.json")
	info, err := os.Stat(credFile)
	if err != nil {
		t.Fatalf("credentials.json missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	// Verify events flush gzipped batch
	app.enqueueEvent(AccessEvent{Ts: time.Now().Unix(), IP: "198.51.100.1", Method: "GET", Path: "/", Status: 200, Action: "allow"})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && receivedEvents.Load() == 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if receivedEvents.Load() != 1 {
		t.Fatalf("expected 1 flushed event, got %d", receivedEvents.Load())
	}

	// Trigger 401 -> automatic re-enroll with sk_node_rotated
	mode.Store(1)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c := app.getCredentials(); c != nil && c.APIKey == "sk_node_rotated" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c := app.getCredentials(); c == nil || c.APIKey != "sk_node_rotated" {
		t.Fatal("expected automatic re-enrollment on 401")
	}

	_ = app.Stop()

	// Verify fail-open when central is unreachable
	appDown := &App{
		cfg: Config{
			CentralURL:        "http://127.0.0.1:1",
			EnrollToken:       "enr_test",
			NodeName:          "edge-offline",
			SyncInterval:      50 * time.Millisecond,
			FlushInterval:     50 * time.Millisecond,
			BlockMode:         "html",
			BlockStatus:       403,
			AllowInsecureHTTP: true,
		},
		dataDir:    t.TempDir(),
		httpClient: &http.Client{Timeout: 100 * time.Millisecond},
		eventsCh:   make(chan AccessEvent, eventQueueCapacity),
	}
	mDown := &Middleware{app: appDown}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "198.51.100.200:1234"
	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err := mDown.ServeHTTP(rec, req, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected fail-open 200 when central unreachable, got %d", rec.Code)
	}
}

func TestStatusRecorderIgnoresInformational1xx(t *testing.T) {
	inner := httptest.NewRecorder()
	rec := newStatusRecorder(inner)
	rec.WriteHeader(http.StatusEarlyHints)
	rec.WriteHeader(http.StatusNotFound)
	if rec.status != http.StatusNotFound {
		t.Fatalf("expected final status 404 after 103 Early Hints, got %d", rec.status)
	}
}

func TestSyncRestoresDeltasOnServerErrorAndSkipsEventsWhenForbidden(t *testing.T) {
	var syncStatus atomic.Int32
	syncStatus.Store(http.StatusServiceUnavailable)
	var eventCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/sync":
			w.WriteHeader(int(syncStatus.Load()))
		case "/api/v1/events":
			eventCalls.Add(1)
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	defer srv.Close()

	app := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			NodeName:          "edge-err",
			AllowInsecureHTTP: true,
		},
		httpClient: srv.Client(),
	}
	app.setCredentials(&Credentials{CentralURL: srv.URL, NodeID: "nd_1", NodeName: "edge-err", APIKey: "sk_node_x"})
	app.blockedDelta.Add(3)
	app.requestsDelta.Add(25)

	code, err := app.syncOnce(context.Background())
	if err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 sync error, got code=%d err=%v", code, err)
	}
	if app.blockedDelta.Load() != 3 || app.requestsDelta.Load() != 25 {
		t.Fatalf("expected heartbeat deltas restored after 503, got blocked=%d reqs=%d", app.blockedDelta.Load(), app.requestsDelta.Load())
	}

	// 403 marks nodeBlocked and suppresses /api/v1/events spam
	syncStatus.Store(http.StatusForbidden)
	code, _ = app.syncOnce(context.Background())
	if code != http.StatusForbidden || !app.nodeBlocked.Load() {
		t.Fatalf("expected 403 to set nodeBlocked, code=%d blocked=%v", code, app.nodeBlocked.Load())
	}
	if err := app.postEvents(context.Background(), []AccessEvent{{IP: "198.51.100.1", Method: "GET", Path: "/"}}); err != nil {
		t.Fatalf("unexpected error posting while blocked: %v", err)
	}
	if eventCalls.Load() != 0 {
		t.Fatalf("expected 0 /events HTTP calls while nodeBlocked, got %d", eventCalls.Load())
	}

	// 304 clears nodeBlocked so events resume
	syncStatus.Store(http.StatusNotModified)
	code, err = app.syncOnce(context.Background())
	if err != nil || code != http.StatusNotModified || app.nodeBlocked.Load() {
		t.Fatalf("expected 304 to clear nodeBlocked, code=%d err=%v blocked=%v", code, err, app.nodeBlocked.Load())
	}
	if err := app.postEvents(context.Background(), []AccessEvent{{IP: "198.51.100.1", Method: "GET", Path: "/"}}); err != nil {
		t.Fatalf("expected events post to succeed after unblocked: %v", err)
	}
	if eventCalls.Load() != 1 {
		t.Fatalf("expected 1 /events HTTP call after unblocked, got %d", eventCalls.Load())
	}
}

func TestDiskCachedStateAcrossRestarts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sync" {
			payload := SyncPayload{
				ETag: "v9-diskcache",
				Decisions: DecisionsPayload{
					IPs: []string{"198.51.100.201"},
				},
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			_ = json.NewEncoder(gz).Encode(payload)
			_ = gz.Close()
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	app1 := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			NodeName:          "edge-disk",
			AllowInsecureHTTP: true,
		},
		dataDir:    dataDir,
		httpClient: srv.Client(),
	}
	app1.setCredentials(&Credentials{CentralURL: srv.URL, NodeID: "nd_d", NodeName: "edge-disk", APIKey: "sk_node_d"})

	if code, err := app1.syncOnce(context.Background()); err != nil || code != http.StatusOK {
		t.Fatalf("initial sync failed: code=%d err=%v", code, err)
	}

	stateFile := filepath.Join(dataDir, "fairway", "state.json.gz")
	info, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("cached state.json.gz missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on state.json.gz, got %o", info.Mode().Perm())
	}

	// Simulate restart while central is unreachable: loadCachedState restores protection immediately
	app2 := &App{
		cfg: Config{
			CentralURL:        "http://127.0.0.1:1",
			NodeName:          "edge-disk",
			AllowInsecureHTTP: true,
		},
		dataDir: dataDir,
	}
	if ok := app2.loadCachedState(); !ok {
		t.Fatal("expected loadCachedState to restore persisted policy snapshot")
	}
	st := app2.state.Load()
	if st == nil || st.ETag != "v9-diskcache" || !st.IsBanned(netip.MustParseAddr("198.51.100.201")) {
		t.Fatalf("cached state did not restore ETag and banned IP: %+v", st)
	}
}

func TestLocalInstantBanSelfDefense(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:       "plain",
			BlockStatus:     403,
			LogStaticAssets: true,
		},
		localBans: newLocalBanCache(60 * time.Second),
		eventsCh:  make(chan AccessEvent, eventQueueCapacity),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag:      "v1-local",
		Allowlist: []string{"192.0.2.5/32"},
		URLRules: []URLRulePayload{
			{
				ID:        "rule_env",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env"},
				Action:    "instant_ban",
			},
			{
				ID:        "rule_count",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/sqli"},
				Action:    "block_and_count",
			},
		},
	}))

	m := &Middleware{app: app}
	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. Hit instant_ban rule -> blocked AND added to localBans
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "https://example.com/.env", nil)
	req1.RemoteAddr = "198.51.100.88:4444"
	if err := m.ServeHTTP(rec1, req1, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec1.Code != 403 {
		t.Fatalf("expected 403 on /.env, got %d", rec1.Code)
	}

	// 2. Immediate follow-up request to benign path from same IP is blocked locally without waiting for /sync
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://example.com/index.html", nil)
	req2.RemoteAddr = "198.51.100.88:4445"
	if err := m.ServeHTTP(rec2, req2, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != 403 {
		t.Fatalf("expected local instant self-ban 403 on /index.html, got %d", rec2.Code)
	}

	// 3. block_and_count rule does NOT trigger local instant self-ban
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "https://example.com/sqli", nil)
	req3.RemoteAddr = "198.51.100.89:4446"
	_ = m.ServeHTTP(rec3, req3, nextOK)
	if rec3.Code != 403 {
		t.Fatalf("expected 403 on /sqli, got %d", rec3.Code)
	}
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodGet, "https://example.com/index.html", nil)
	req4.RemoteAddr = "198.51.100.89:4447"
	_ = m.ServeHTTP(rec4, req4, nextOK)
	if rec4.Code != 200 {
		t.Fatalf("block_and_count should not local-ban benign follow-up, got %d", rec4.Code)
	}

	// 4. Expired local ban clears automatically
	ip := netip.MustParseAddr("198.51.100.88")
	if app.localBans.IsBanned(ip, time.Now().Unix()+120) {
		t.Fatal("expected local ban to expire after TTL")
	}
}

func TestStaticAssetTelemetryFilter(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:       "plain",
			BlockStatus:     403,
			LogStaticAssets: false,
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	m := &Middleware{app: app}

	send := func(urlPath string, status int) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://example.com"+urlPath, nil)
		req.RemoteAddr = "198.51.100.12:1234"
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			w.WriteHeader(status)
			return nil
		})
		if err := m.ServeHTTP(rec, req, next); err != nil {
			t.Fatal(err)
		}
	}

	send("/assets/app.css", http.StatusOK)       // skipped
	send("/assets/logo.PNG", http.StatusOK)      // skipped (case-insensitive)
	send("/assets/missing.css", http.StatusNotFound) // logged (4xx)
	send("/api/v1/items", http.StatusOK)         // logged (non-static)

	if app.requestsDelta.Load() != 4 {
		t.Fatalf("expected all 4 requests counted in requestsDelta, got %d", app.requestsDelta.Load())
	}
	if len(app.eventsCh) != 2 {
		t.Fatalf("expected only 2 non-static/4xx events enqueued, got %d", len(app.eventsCh))
	}
	ev1 := <-app.eventsCh
	ev2 := <-app.eventsCh
	if ev1.Path != "/assets/missing.css" || ev2.Path != "/api/v1/items" {
		t.Fatalf("unexpected logged paths: %q, %q", ev1.Path, ev2.Path)
	}
}

func TestSyncSendsETagAndDroppedEventsHeaders(t *testing.T) {
	var gotETag, gotDropped string
	var failFirst atomic.Bool
	failFirst.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/sync" {
			gotETag = r.Header.Get("X-Fairway-ETag")
			gotDropped = r.Header.Get("X-Fairway-Dropped-Events")
			if failFirst.Swap(false) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer srv.Close()

	app := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			NodeName:          "edge-hdr",
			AllowInsecureHTTP: true,
		},
		httpClient: srv.Client(),
	}
	app.setCredentials(&Credentials{CentralURL: srv.URL, NodeID: "nd_h", NodeName: "edge-hdr", APIKey: "sk_node_h"})
	app.state.Store(BuildMatcherState(SyncPayload{ETag: "v7-abc12345"}))
	app.droppedEvents.Add(42)

	// First call fails with 503 -> droppedEvents must be restored
	if code, err := app.syncOnce(context.Background()); err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got code=%d err=%v", code, err)
	}
	if app.droppedEvents.Load() != 42 {
		t.Fatalf("expected droppedEvents restored to 42 after 503, got %d", app.droppedEvents.Load())
	}

	// Second call succeeds with 304 -> headers reported and counter drained
	if code, err := app.syncOnce(context.Background()); err != nil || code != http.StatusNotModified {
		t.Fatalf("expected 304, got code=%d err=%v", code, err)
	}
	if gotETag != "v7-abc12345" || gotDropped != "42" {
		t.Fatalf("unexpected sync headers: etag=%q dropped=%q", gotETag, gotDropped)
	}
	if app.droppedEvents.Load() != 0 {
		t.Fatalf("expected droppedEvents drained to 0, got %d", app.droppedEvents.Load())
	}
}

func TestURLRuleMethodsWildcardHostsAndHeaderTarget(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-scoped-rules",
		URLRules: []URLRulePayload{
			{
				ID:           "rule_wp_post_only",
				Name:         "WP Login POST Only",
				Target:       "path",
				MatchType:    "exact",
				Patterns:     []string{"/wp-login.php"},
				Methods:      []string{"POST"},
				IncludeHosts: []string{"*.blog.example.com", "main.example.com"},
				ExcludeHosts: []string{"staging.blog.example.com"},
				Action:       "block_and_count",
			},
			{
				ID:         "rule_hdr_jndi",
				Name:       "Referer Log4Shell",
				Target:     "header",
				HeaderName: "referer",
				MatchType:  "contains_ci",
				Patterns:   []string{"${jndi:"},
				Action:     "instant_ban",
			},
		},
	})

	// 1. GET /wp-login.php on included host -> skipped (method mismatch)
	reqGet := httptest.NewRequest(http.MethodGet, "https://eu.blog.example.com/wp-login.php", nil)
	if r, ok := state.MatchURLRule(reqGet); ok {
		t.Fatalf("expected GET to skip POST-only rule, matched %q", r.ID)
	}

	// 2. POST /wp-login.php on wildcard included host -> matches
	reqPostOK := httptest.NewRequest(http.MethodPost, "https://eu.blog.example.com/wp-login.php", nil)
	if r, ok := state.MatchURLRule(reqPostOK); !ok || r.ID != "rule_wp_post_only" {
		t.Fatalf("expected rule_wp_post_only on wildcard host, got ok=%v id=%q", ok, r.ID)
	}

	// 3. POST /wp-login.php on excluded subdomain -> skipped
	reqExcluded := httptest.NewRequest(http.MethodPost, "https://staging.blog.example.com/wp-login.php", nil)
	if r, ok := state.MatchURLRule(reqExcluded); ok {
		t.Fatalf("expected excluded host to skip rule, matched %q", r.ID)
	}

	// 4. POST /wp-login.php on non-included host (and suffix trap evilblog.example.com) -> skipped
	reqOther := httptest.NewRequest(http.MethodPost, "https://evilblog.example.com/wp-login.php", nil)
	if r, ok := state.MatchURLRule(reqOther); ok {
		t.Fatalf("expected non-matching host to skip rule, matched %q", r.ID)
	}

	// 5. Header target matches case-insensitive header name and multi-value headers
	reqHdr := httptest.NewRequest(http.MethodGet, "https://other.example.org/", nil)
	reqHdr.Header.Add("Referer", "https://benign.example.org/")
	reqHdr.Header.Add("Referer", "${JNDI:ldap://evil.example/a}")
	if r, ok := state.MatchURLRule(reqHdr); !ok || r.ID != "rule_hdr_jndi" {
		t.Fatalf("expected rule_hdr_jndi to match Referer header, got ok=%v id=%q", ok, r.ID)
	}
}

func TestACMEChallengeBypassHardening(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:   "plain",
			BlockStatus: 403,
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag: "v1-acme",
		Decisions: DecisionsPayload{
			IPs: []string{"198.51.100.50"},
		},
		URLRules: []URLRulePayload{
			{
				ID:        "rule_env",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env"},
				Action:    "instant_ban",
			},
		},
	}))

	m := &Middleware{app: app}
	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusCreated)
		return nil
	})

	cases := []struct {
		name      string
		method    string
		path      string
		rawPath   string
		wantAllow bool
	}{
		{"valid_get", http.MethodGet, "/.well-known/acme-challenge/abc123_XYZ-0", "", true},
		{"valid_head", http.MethodHead, "/.well-known/acme-challenge/token-99", "", true},
		{"post_rejected", http.MethodPost, "/.well-known/acme-challenge/abc123", "", false},
		{"empty_token", http.MethodGet, "/.well-known/acme-challenge/", "", false},
		{"trailing_slash", http.MethodGet, "/.well-known/acme-challenge/abc123/", "", false},
		{"extra_segment", http.MethodGet, "/.well-known/acme-challenge/abc/def", "", false},
		{"dotdot_traversal", http.MethodGet, "/.well-known/acme-challenge/../../.env", "", false},
		{"percent_encoded", http.MethodGet, "/.well-known/acme-challenge/%2e%2e/.env", "", false},
		{"rawpath_percent", http.MethodGet, "/.well-known/acme-challenge/token", "/.well-known/acme-challenge/%74oken", false},
		{"rawpath_dotdot", http.MethodGet, "/.well-known/acme-challenge/token", "/.well-known/acme-challenge/a/../token", false},
		{"backslash", http.MethodGet, `/.well-known/acme-challenge/a\b`, "", false},
		{"dot_in_token", http.MethodGet, "/.well-known/acme-challenge/a.b", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, "https://example.com/placeholder", nil)
			req.URL.Path = tc.path
			req.URL.RawPath = tc.rawPath
			req.RemoteAddr = "198.51.100.50:1234"
			if err := m.ServeHTTP(rec, req, nextOK); err != nil {
				t.Fatal(err)
			}
			if tc.wantAllow && rec.Code != http.StatusCreated {
				t.Fatalf("expected ACME bypass 201, got %d", rec.Code)
			}
			if !tc.wantAllow && rec.Code != http.StatusForbidden {
				t.Fatalf("expected ACME rejection 403, got %d", rec.Code)
			}
		})
	}
}

func TestDryRunRulePrecedenceNoShadowing(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-prec",
		URLRules: []URLRulePayload{
			{
				ID:        "a_dry_instant",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env"},
				Action:    "instant_ban",
				DryRun:    true,
			},
			{
				ID:        "b_log_only",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env", "/admin", "/logme"},
				Action:    "log_only",
				DryRun:    false,
			},
			{
				ID:        "c_block_count",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env", "/admin"},
				Action:    "block_and_count",
				DryRun:    false,
			},
			{
				ID:        "z_active_instant",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/.env"},
				Action:    "instant_ban",
				DryRun:    false,
			},
			{
				ID:        "a_dry_logme",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/logme"},
				Action:    "instant_ban",
				DryRun:    true,
			},
			{
				ID:        "z_tier_order_2",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/same-tier"},
				Action:    "block_and_count",
			},
			{
				ID:        "a_tier_order_1",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/same-tier"},
				Action:    "block_and_count",
			},
		},
	})

	// 1. Active instant_ban beats dry_run, log_only, and block_and_count even with lexicographically larger ID
	r1 := httptest.NewRequest(http.MethodGet, "https://example.com/.env", nil)
	if rule, ok := state.MatchURLRule(r1); !ok || rule.ID != "z_active_instant" {
		t.Fatalf("expected z_active_instant, got ok=%v id=%q", ok, rule.ID)
	}

	// 2. Active block_and_count beats log_only
	r2 := httptest.NewRequest(http.MethodGet, "https://example.com/admin", nil)
	if rule, ok := state.MatchURLRule(r2); !ok || rule.ID != "c_block_count" {
		t.Fatalf("expected c_block_count, got ok=%v id=%q", ok, rule.ID)
	}

	// 3. Active log_only beats dry_run
	r3 := httptest.NewRequest(http.MethodGet, "https://example.com/logme", nil)
	if rule, ok := state.MatchURLRule(r3); !ok || rule.ID != "b_log_only" {
		t.Fatalf("expected b_log_only, got ok=%v id=%q", ok, rule.ID)
	}

	// 4. Within the same tier, ID order is preserved
	r4 := httptest.NewRequest(http.MethodGet, "https://example.com/same-tier", nil)
	if rule, ok := state.MatchURLRule(r4); !ok || rule.ID != "a_tier_order_1" {
		t.Fatalf("expected a_tier_order_1, got ok=%v id=%q", ok, rule.ID)
	}
}

func TestMatcherEdgeCasesNormalizationIPv6AndEmptyPatterns(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)

	state := BuildMatcherStateWithLogger(SyncPayload{
		ETag: "v1-edge",
		Decisions: DecisionsPayload{
			IPs: []string{"fe80::1%eth0", "::ffff:198.51.100.77"},
			CIDRs: []string{
				"::ffff:0:0/80",       // MUST NOT clamp to 0.0.0.0/0
				"::ffff:192.0.2.0/120", // Maps cleanly to 192.0.2.0/24
				"2001:db8::/32",       // Native IPv6 CIDR
			},
		},
		URLRules: []URLRulePayload{
			{
				ID:           "rule_git_dir",
				Target:       "path",
				MatchType:    "prefix",
				Patterns:     []string{"/.git/"},
				IncludeHosts: []string{"app.example.com", "*.blog.example.com"},
				ExcludeHosts: []string{"safe.blog.example.com"},
				Action:       "instant_ban",
			},
			{
				ID:        "rule_empty_prefix",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{""},
				Action:    "instant_ban",
			},
			{
				ID:        "rule_empty_contains",
				Target:    "path",
				MatchType: "contains_ci",
				Patterns:  []string{""},
				Action:    "instant_ban",
			},
			{
				ID:        "rule_empty_regex",
				Target:    "path",
				MatchType: "regex",
				Patterns:  []string{""},
				Action:    "instant_ban",
			},
			{
				ID:        "rule_exact_empty_ua",
				Target:    "user_agent",
				MatchType: "exact",
				Patterns:  []string{""},
				Action:    "log_only",
			},
		},
	}, logger)

	// 1. Empty patterns for prefix/contains_ci/regex warned and skipped -> do not match normal paths
	if logs.Len() < 3 {
		t.Fatalf("expected >=3 warning logs for empty patterns, got %d", logs.Len())
	}
	reqNormal := httptest.NewRequest(http.MethodGet, "https://other.example.org/hello", nil)
	reqNormal.Header.Set("User-Agent", "Mozilla/5.0")
	if r, ok := state.MatchURLRule(reqNormal); ok {
		t.Fatalf("empty patterns must not match normal request, matched %q", r.ID)
	}

	// Exact empty UA rule still matches empty UA
	reqEmptyUA := httptest.NewRequest(http.MethodGet, "https://other.example.org/hello", nil)
	if r, ok := state.MatchURLRule(reqEmptyUA); !ok || r.ID != "rule_exact_empty_ua" {
		t.Fatalf("expected rule_exact_empty_ua on empty UA, got ok=%v id=%q", ok, r.ID)
	}

	// 2. Trailing slash preserved across traversal collapse for /.git/
	for _, p := range []string{"/foo/../.git/", "/foo/../.git/.", "/foo/../.git/bar/..", "/%2e%2e/.git/"} {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+p, nil)
		req.Header.Set("User-Agent", "curl")
		if r, ok := state.MatchURLRule(req); !ok || r.ID != "rule_git_dir" {
			t.Fatalf("expected rule_git_dir on %q, got ok=%v id=%q", p, ok, r.ID)
		}
	}
	// Backslash traversal with trailing backslash
	reqBS := httptest.NewRequest(http.MethodGet, "https://app.example.com/placeholder", nil)
	reqBS.URL.Path = `/foo\..\.git\`
	reqBS.URL.RawPath = `/foo\..\.git\`
	reqBS.Header.Set("User-Agent", "curl")
	if r, ok := state.MatchURLRule(reqBS); !ok || r.ID != "rule_git_dir" {
		t.Fatalf("expected rule_git_dir on backslash dir traversal, got ok=%v id=%q", ok, r.ID)
	}
	if got := cleanURLPath("/foo/.."); got != "/" {
		t.Fatalf("cleanURLPath(/foo/..) = %q, want /", got)
	}

	// 3. Trailing dot in Host header does not evade include_hosts or exclude_hosts
	reqDotInclude := httptest.NewRequest(http.MethodGet, "https://app.example.com.:8443/.git/HEAD", nil)
	reqDotInclude.Header.Set("User-Agent", "curl")
	if r, ok := state.MatchURLRule(reqDotInclude); !ok || r.ID != "rule_git_dir" {
		t.Fatalf("expected trailing-dot Host to match include_hosts, got ok=%v id=%q", ok, r.ID)
	}
	reqDotWildcard := httptest.NewRequest(http.MethodGet, "https://eu.blog.example.com./.git/HEAD", nil)
	reqDotWildcard.Header.Set("User-Agent", "curl")
	if r, ok := state.MatchURLRule(reqDotWildcard); !ok || r.ID != "rule_git_dir" {
		t.Fatalf("expected trailing-dot Host to match wildcard include_hosts, got ok=%v id=%q", ok, r.ID)
	}
	reqDotExclude := httptest.NewRequest(http.MethodGet, "https://safe.blog.example.com./.git/HEAD", nil)
	reqDotExclude.Header.Set("User-Agent", "curl")
	if r, ok := state.MatchURLRule(reqDotExclude); ok {
		t.Fatalf("expected trailing-dot Host to match exclude_hosts, got matched %q", r.ID)
	}

	// 4. ::ffff:0:0/80 does NOT clamp to 0.0.0.0/0 and ban arbitrary IPv4
	if state.IsBanned(netip.MustParseAddr("1.2.3.4")) {
		t.Fatal("::ffff:0:0/80 erroneously clamped to 0.0.0.0/0 and banned 1.2.3.4")
	}
	// ::ffff:192.0.2.0/120 DOES map to 192.0.2.0/24
	if !state.IsBanned(netip.MustParseAddr("192.0.2.42")) {
		t.Fatal("expected 192.0.2.42 to match ::ffff:192.0.2.0/120")
	}
	if state.IsBanned(netip.MustParseAddr("192.0.3.1")) {
		t.Fatal("192.0.3.1 should not match ::ffff:192.0.2.0/120")
	}
	// Native IPv6 CIDR
	if !state.IsBanned(netip.MustParseAddr("2001:db8::cafe")) {
		t.Fatal("expected 2001:db8::cafe to match 2001:db8::/32")
	}
	// Zone-stripped IPv6 and unmapped IPv4-in-IPv6 individual bans
	if !state.IsBanned(netip.MustParseAddr("fe80::1%en0")) {
		t.Fatalf("expected zone-qualified %s to match banned fe80::1", "fe80::1%en0")
	}
	if !state.IsBanned(netip.MustParseAddr("198.51.100.77")) {
		t.Fatal("expected 198.51.100.77 to match ::ffff:198.51.100.77")
	}
}

func TestAppCleanupRedirectPolicyAndConfig(t *testing.T) {
	// 1. App implements caddy.CleanerUpper and Cleanup() stops goroutines cleanly
	var cleaner caddy.CleanerUpper = &App{}
	_ = cleaner

	app := &App{
		cfg: Config{
			SyncInterval:  10 * time.Millisecond,
			FlushInterval: 10 * time.Millisecond,
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	app.ensureStarted()
	if err := app.Cleanup(); err != nil {
		t.Fatalf("Cleanup() returned error: %v", err)
	}
	// Calling Stop/Cleanup again is idempotent
	if err := app.Stop(); err != nil {
		t.Fatalf("Stop() after Cleanup() returned error: %v", err)
	}

	// 2. Provision sets CheckRedirect to refuse following 3xx redirects
	redirected := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/target", http.StatusFound)
			return
		}
		redirected = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var pApp App
	t.Setenv("FAIRWAY_URL", "")
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := pApp.Provision(caddyCtx); err != nil {
		t.Fatalf("App.Provision failed: %v", err)
	}
	defer func() { _ = pApp.Cleanup() }()

	resp, err := pApp.httpClient.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("GET /redirect failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || redirected {
		t.Fatalf("expected httpClient not to follow redirects: status=%d redirected=%v", resp.StatusCode, redirected)
	}
}

func TestLoadConfigFromEnvAndCaddyfile(t *testing.T) {
	t.Setenv("FAIRWAY_URL", "https://central.example.com/")
	t.Setenv("FAIRWAY_ENROLL_TOKEN", "tok_123")
	t.Setenv("FAIRWAY_NODE_NAME", "edge-custom")
	t.Setenv("FAIRWAY_SYNC_INTERVAL", "30s")
	t.Setenv("FAIRWAY_FLUSH_INTERVAL", "2s")
	t.Setenv("FAIRWAY_BLOCK_MODE", "custom_status")
	t.Setenv("FAIRWAY_BLOCK_STATUS", "451")
	t.Setenv("FAIRWAY_DRY_RUN", "true")
	t.Setenv("FAIRWAY_ALLOW_INSECURE_HTTP", "1")
	t.Setenv("FAIRWAY_LOG_STATIC_ASSETS", "false")

	cfg := LoadConfigFromEnv()
	if cfg.CentralURL != "https://central.example.com" ||
		cfg.EnrollToken != "tok_123" ||
		cfg.NodeName != "edge-custom" ||
		cfg.SyncInterval != 30*time.Second ||
		cfg.FlushInterval != 2*time.Second ||
		cfg.BlockMode != "custom_status" ||
		cfg.BlockStatus != 451 ||
		!cfg.DryRun ||
		!cfg.AllowInsecureHTTP ||
		cfg.LogStaticAssets {
		t.Fatalf("unexpected parsed Config: %+v", cfg)
	}

	// FAIRWAY_BLOCK_STATUS outside 400..599 falls back to 403
	for _, bad := range []string{"200", "302", "399", "600", "abc"} {
		t.Setenv("FAIRWAY_BLOCK_STATUS", bad)
		if got := LoadConfigFromEnv().BlockStatus; got != 403 {
			t.Fatalf("FAIRWAY_BLOCK_STATUS=%q should default to 403, got %d", bad, got)
		}
	}

	// Caddyfile parsing
	parse := func(input string) (*Middleware, error) {
		var m Middleware
		d := caddyfile.NewTestDispenser(input)
		return &m, m.UnmarshalCaddyfile(d)
	}
	if m, err := parse("fairway"); err != nil || m.DryRun || m.Disabled {
		t.Fatalf("fairway bare failed: m=%+v err=%v", m, err)
	}
	if m, err := parse("fairway dry_run"); err != nil || !m.DryRun || m.Disabled {
		t.Fatalf("fairway dry_run failed: m=%+v err=%v", m, err)
	}
	if m, err := parse("fairway off"); err != nil || !m.Disabled {
		t.Fatalf("fairway off failed: m=%+v err=%v", m, err)
	}
	if m, err := parse("fairway {\n\tdry_run\n}"); err != nil || !m.DryRun {
		t.Fatalf("fairway block dry_run failed: m=%+v err=%v", m, err)
	}
	if _, err := parse("fairway bogus"); err == nil {
		t.Fatal("expected error for unknown arg")
	}
	if _, err := parse("fairway dry_run extra"); err == nil {
		t.Fatal("expected error for extra arg")
	}
	if _, err := parse("fairway {\n\tbogus\n}"); err == nil {
		t.Fatal("expected error for unknown subdirective")
	}
}

func TestBlockPageModesHeadersAndCustomStatus(t *testing.T) {
	// 1. custom_status sends empty body with configured status + Cache-Control: no-store
	recCustom := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	writeBlockResponse(recCustom, req, "custom_status", http.StatusUnavailableForLegalReasons, "fw-11112222")
	if recCustom.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("custom_status code=%d, want 451", recCustom.Code)
	}
	if recCustom.Body.Len() != 0 {
		t.Fatalf("custom_status expected empty body, got %q", recCustom.Body.String())
	}
	if recCustom.Header().Get("Cache-Control") != "no-store" || recCustom.Header().Get("X-Fairway-Ref") != "fw-11112222" {
		t.Fatalf("missing headers on custom_status: %v", recCustom.Header())
	}

	// 2. plain mode uses http.StatusText(statusCode)
	recPlain := httptest.NewRecorder()
	writeBlockResponse(recPlain, req, "plain", http.StatusTooManyRequests, "fw-33334444")
	if recPlain.Code != http.StatusTooManyRequests {
		t.Fatalf("plain code=%d, want 429", recPlain.Code)
	}
	if !strings.Contains(recPlain.Body.String(), "429 Too Many Requests (Reference ID: fw-33334444)") {
		t.Fatalf("unexpected plain body: %q", recPlain.Body.String())
	}
	if recPlain.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store on plain response")
	}

	// 3. html mode sets Cache-Control: no-store and clamps invalid status (<400) to 403
	recHTML := httptest.NewRecorder()
	reqHTML := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqHTML.Header.Set("Accept", "text/html")
	writeBlockResponse(recHTML, reqHTML, "html", 200, "fw-55556666")
	if recHTML.Code != http.StatusForbidden {
		t.Fatalf("expected invalid status 200 clamped to 403, got %d", recHTML.Code)
	}
	if recHTML.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control: no-store on html response")
	}
}

func TestHandlerErrorStatusCaptureAndEventTruncation(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:       "plain",
			BlockStatus:     403,
			LogStaticAssets: false, // Ensure 404 HandlerError on static asset is still logged
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	m := &Middleware{app: app}

	// 1. Caddy HandlerError(404) on static asset without WriteHeader -> logged as 404
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "https://example.com/missing.css", nil)
	req1.RemoteAddr = "198.51.100.10:1234"
	err404 := caddyhttp.Error(http.StatusNotFound, errors.New("file not found"))
	if err := m.ServeHTTP(rec1, req1, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return err404
	})); !errors.Is(err, err404) {
		t.Fatalf("expected err404 propagated, got %v", err)
	}

	// 2. HandlerError with StatusCode 0 -> falls back to 500
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://example.com/api/crash", nil)
	req2.RemoteAddr = "198.51.100.10:1234"
	_ = m.ServeHTTP(rec2, req2, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.HandlerError{Err: errors.New("unknown")}
	}))

	// 3. Plain non-HandlerError -> falls back to 500
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "https://example.com/api/boom", nil)
	req3.RemoteAddr = "198.51.100.10:1234"
	_ = m.ServeHTTP(rec3, req3, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return errors.New("generic upstream failure")
	}))

	// 4. Oversized Host, Path, Query, UA are truncated without breaking UTF-8
	rec4 := httptest.NewRecorder()
	longPath := "/" + strings.Repeat("a", 3000)
	longQuery := "q=" + strings.Repeat("é", 1500) // 3000+ UTF-8 bytes
	req4 := httptest.NewRequest(http.MethodGet, "https://example.com/ok", nil)
	req4.Host = strings.Repeat("h", 400)
	req4.URL.Path = longPath
	req4.URL.RawQuery = longQuery
	req4.Header.Set("User-Agent", strings.Repeat("u", 900))
	req4.RemoteAddr = "198.51.100.10:1234"
	_ = m.ServeHTTP(rec4, req4, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	}))

	if len(app.eventsCh) != 4 {
		t.Fatalf("expected 4 logged events, got %d", len(app.eventsCh))
	}
	ev1 := <-app.eventsCh
	ev2 := <-app.eventsCh
	ev3 := <-app.eventsCh
	ev4 := <-app.eventsCh

	if ev1.Status != http.StatusNotFound {
		t.Fatalf("ev1 status=%d, want 404", ev1.Status)
	}
	if ev2.Status != http.StatusInternalServerError {
		t.Fatalf("ev2 status=%d, want 500", ev2.Status)
	}
	if ev3.Status != http.StatusInternalServerError {
		t.Fatalf("ev3 status=%d, want 500", ev3.Status)
	}
	if len(ev4.Host) != maxEventHostLen ||
		len(ev4.Path) != maxEventPathLen ||
		len(ev4.Query) > maxEventQueryLen ||
		!utf8.ValidString(ev4.Query) ||
		len(ev4.UA) != maxEventUALen {
		t.Fatalf("truncation failed: host=%d path=%d query=%d (validUTF8=%v) ua=%d",
			len(ev4.Host), len(ev4.Path), len(ev4.Query), utf8.ValidString(ev4.Query), len(ev4.UA))
	}
}

func TestDryRunServeHTTPPaths(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:   "plain",
			BlockStatus: 403,
			DryRun:      false,
		},
		eventsCh: make(chan AccessEvent, eventQueueCapacity),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag: "v1-dry",
		Decisions: DecisionsPayload{
			IPs: []string{"198.51.100.60"},
		},
		URLRules: []URLRulePayload{
			{
				ID:        "rule_dry_only",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/dry-target"},
				Action:    "instant_ban",
				DryRun:    true,
			},
		},
	}))

	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. Middleware-level DryRun lets banned IP pass and logs dry_run_block
	mDry := &Middleware{app: app, DryRun: true}
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req1.RemoteAddr = "198.51.100.60:1234"
	if err := mDry.ServeHTTP(rec1, req1, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected dry-run middleware to allow banned IP, got %d", rec1.Code)
	}

	// 2. Rule-level DryRun lets matching request pass even with enforcing middleware
	mEnforce := &Middleware{app: app}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://example.com/dry-target", nil)
	req2.RemoteAddr = "198.51.100.61:1234"
	if err := mEnforce.ServeHTTP(rec2, req2, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected rule-level dry-run to allow request, got %d", rec2.Code)
	}

	ev1 := <-app.eventsCh
	ev2 := <-app.eventsCh
	if ev1.Action != "dry_run_block" {
		t.Fatalf("ev1 action=%q, want dry_run_block", ev1.Action)
	}
	if ev2.Action != "dry_run_rule" || ev2.RuleID != "rule_dry_only" {
		t.Fatalf("ev2 action=%q rule=%q, want dry_run_rule/rule_dry_only", ev2.Action, ev2.RuleID)
	}
}

func TestLocalBanCacheThrottlingEvictionAndConcurrency(t *testing.T) {
	// 1. Throttled pruning + soonest-expiring eviction when full
	cache := newLocalBanCache(10 * time.Second)
	cache.maxEntries = 3
	cache.pruneAt = 2

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")
	ip3 := netip.MustParseAddr("198.51.100.3")
	ip4 := netip.MustParseAddr("198.51.100.4")

	// Add 3 entries with distinct expiries: ip1 exp=110, ip2 exp=112, ip3 exp=115
	cache.Add(ip1, 100)
	cache.Add(ip2, 102)
	cache.Add(ip3, 105)
	if cache.Len() != 3 {
		t.Fatalf("expected len 3, got %d", cache.Len())
	}

	// Cache is full and none expired at t=106 -> adding ip4 MUST evict soonest-expiring (ip1)
	cache.Add(ip4, 106)
	if cache.Len() != 3 {
		t.Fatalf("expected len 3 after eviction, got %d", cache.Len())
	}
	if cache.IsBanned(ip1, 106) {
		t.Fatal("expected soonest-expiring ip1 to be evicted")
	}
	if !cache.IsBanned(ip4, 106) || !cache.IsBanned(ip2, 106) || !cache.IsBanned(ip3, 106) {
		t.Fatal("expected ip2, ip3, ip4 to remain banned")
	}

	// 2. Throttled pruning: when below cap, pruneLocked runs at most once per 5s
	cache2 := newLocalBanCache(10 * time.Second)
	cache2.maxEntries = 10
	cache2.pruneAt = 2
	cache2.Add(ip1, 100) // exp=110
	cache2.Add(ip2, 105) // exp=115
	// At t=111, len>=pruneAt and !hasPruned -> prunes ip1 (lastPrune=111)
	cache2.Add(ip3, 111) // exp=121
	if cache2.Len() != 2 {
		t.Fatalf("expected ip1 pruned at t=111, len=%d", cache2.Len())
	}
	// At t=115 (only 4s since lastPrune=111), ip2 is expired but prune is throttled
	cache2.Add(ip4, 115)
	if cache2.Len() != 3 {
		t.Fatalf("expected prune throttled at t=115 (4s < 5s), len=%d", cache2.Len())
	}
	// At t=116 (5s since lastPrune=111), prune runs and removes expired ip2
	ip5 := netip.MustParseAddr("198.51.100.5")
	cache2.Add(ip5, 116)
	if cache2.Len() != 3 { // ip3, ip4, ip5 remain; ip2 removed
		t.Fatalf("expected ip2 pruned at t=116, len=%d", cache2.Len())
	}

	// 3. Concurrent Add & IsBanned stress test
	conc := newLocalBanCache(30 * time.Second)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				ip := netip.AddrFrom4([4]byte{198, 51, byte(id), byte(i)})
				conc.Add(ip, 1000+int64(i))
				_ = conc.IsBanned(ip, 1000+int64(i))
			}
		}(g)
	}
	wg.Wait()
	if conc.Len() == 0 {
		t.Fatal("expected non-empty cache after concurrent adds")
	}
}

func TestCredentialRaceEventsDrainAndDroppedEvents(t *testing.T) {
	// 1. clearCredentialsIfMatching protects freshly rotated credentials from stale 401s
	appRace := &App{}
	appRace.setCredentials(&Credentials{APIKey: "sk_new"})
	appRace.clearCredentialsIfMatching("sk_old")
	if c := appRace.getCredentials(); c == nil || c.APIKey != "sk_new" {
		t.Fatalf("stale 401 wiped rotated credentials: %+v", c)
	}
	appRace.clearCredentialsIfMatching("sk_new")
	if c := appRace.getCredentials(); c != nil {
		t.Fatalf("matching key should have cleared credentials: %+v", c)
	}

	// 2. postEvents increments droppedEvents on failure and does not wipe newer key on stale 401
	var eventsStatus atomic.Int32
	eventsStatus.Store(http.StatusInternalServerError)
	var receivedCount atomic.Int32
	var receivedBatches atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := int(eventsStatus.Load())
		if st != http.StatusAccepted {
			w.WriteHeader(st)
			return
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer gz.Close()
		var body struct {
			Events []AccessEvent `json:"events"`
		}
		if err := json.NewDecoder(gz).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receivedBatches.Add(1)
		receivedCount.Add(int32(len(body.Events)))
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	app := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			FlushInterval:     10 * time.Second,
			AllowInsecureHTTP: true,
		},
		httpClient: srv.Client(),
		eventsCh:   make(chan AccessEvent, 4),
	}
	app.setCredentials(&Credentials{CentralURL: srv.URL, APIKey: "sk_valid"})

	// postEvents 500 failure increments droppedEvents by len(batch)
	batch := []AccessEvent{{IP: "198.51.100.1"}, {IP: "198.51.100.2"}, {IP: "198.51.100.3"}}
	if err := app.postEvents(context.Background(), batch); err == nil {
		t.Fatal("expected error on 500 from /api/v1/events")
	}
	if app.droppedEvents.Load() != 3 {
		t.Fatalf("expected droppedEvents=3 after failed batch, got %d", app.droppedEvents.Load())
	}

	// eventsCh overflow increments droppedEvents
	for i := 0; i < 6; i++ {
		app.enqueueEvent(AccessEvent{IP: "198.51.100.1"})
	}
	if app.droppedEvents.Load() != 5 { // 3 + 2 overflowed
		t.Fatalf("expected droppedEvents=5 after channel overflow, got %d", app.droppedEvents.Load())
	}

	// 3. Shutdown drain flushes ALL queued events across multiple batches (> eventBatchMax)
	eventsStatus.Store(http.StatusAccepted)
	const totalQueued = eventBatchMax*2 + 75 // 575 events -> 3 batches (250 + 250 + 75)
	appDrain := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			FlushInterval:     time.Hour, // only flush on batch full or shutdown
			AllowInsecureHTTP: true,
		},
		httpClient: srv.Client(),
		eventsCh:   make(chan AccessEvent, eventQueueCapacity),
	}
	appDrain.setCredentials(&Credentials{CentralURL: srv.URL, APIKey: "sk_valid"})
	for i := 0; i < totalQueued; i++ {
		appDrain.enqueueEvent(AccessEvent{IP: "198.51.100.1", Path: fmt.Sprintf("/p/%d", i)})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // immediately trigger shutdown drain in runFlusher
	appDrain.runFlusher(ctx)

	if receivedCount.Load() != totalQueued {
		t.Fatalf("expected shutdown drain to flush all %d events, got %d (batches=%d)",
			totalQueued, receivedCount.Load(), receivedBatches.Load())
	}
	if receivedBatches.Load() < 3 {
		t.Fatalf("expected >=3 batches during multi-batch drain, got %d", receivedBatches.Load())
	}
}

func TestSyncOversizedPayloadAndTempCleanup(t *testing.T) {
	origMax := maxSyncPayloadBytes
	maxSyncPayloadBytes = 256
	defer func() { maxSyncPayloadBytes = origMax }()

	var gzipResp atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := SyncPayload{
			ETag: "v-big",
			Decisions: DecisionsPayload{
				IPs: make([]string, 0, 50),
			},
		}
		for i := 0; i < 50; i++ {
			payload.Decisions.IPs = append(payload.Decisions.IPs, fmt.Sprintf("198.51.100.%d", i))
		}
		if gzipResp.Load() {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_ = json.NewEncoder(gz).Encode(payload)
			_ = gz.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	app := &App{
		cfg: Config{
			CentralURL:        srv.URL,
			NodeName:          "edge-big",
			AllowInsecureHTTP: true,
		},
		httpClient: srv.Client(),
	}
	app.setCredentials(&Credentials{CentralURL: srv.URL, APIKey: "sk_big"})

	// 1. Oversized raw sync response fails explicitly instead of silently truncating
	if _, err := app.syncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized raw sync error, got %v", err)
	}

	// 2. Oversized gzip-decompressed sync response also fails explicitly
	gzipResp.Store(true)
	if _, err := app.syncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized gzip sync error, got %v", err)
	}

	// 3. saveCachedStateAtomic cleans up temp file when os.Rename fails
	dir := t.TempDir()
	// Create a directory at the exact target file path so os.Rename(file, dir) fails
	targetDir := cachedStatePath(dir)
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveCachedStateAtomic(dir, []byte("dummy-gzip")); err == nil {
		t.Fatal("expected saveCachedStateAtomic to fail when target path is a directory")
	}
	entries, err := os.ReadDir(filepath.Dir(targetDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file was not cleaned up after os.Rename failure: %s", e.Name())
		}
	}
}

func TestLoadConfigNodeTags(t *testing.T) {
	t.Setenv("FAIRWAY_NODE_TAGS", " Web-Edge , dmz,web-edge, , PROD-AU ")
	cfg := LoadConfigFromEnv()
	want := []string{"web-edge", "dmz", "prod-au"}
	if len(cfg.NodeTags) != len(want) {
		t.Fatalf("NodeTags = %v, want %v", cfg.NodeTags, want)
	}
	for i := range want {
		if cfg.NodeTags[i] != want[i] {
			t.Fatalf("NodeTags[%d] = %q, want %q", i, cfg.NodeTags[i], want[i])
		}
	}

	t.Setenv("FAIRWAY_NODE_TAGS", "  ,  ")
	if empty := LoadConfigFromEnv().NodeTags; len(empty) != 0 {
		t.Fatalf("expected empty NodeTags, got %v", empty)
	}
}

func TestEnrollSendsNodeTags(t *testing.T) {
	var received map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/nodes/enroll" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Fatalf("decode enroll body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(enrollResponse{
			NodeID: "node-123",
			APIKey: "sk_node_test123",
			Status: "active",
		})
	}))
	defer srv.Close()

	cfg := Config{
		CentralURL:        srv.URL,
		EnrollToken:       "enr_secret",
		NodeName:          "edge-tagged-01",
		NodeTags:          []string{"web-edge", "dmz"},
		AllowInsecureHTTP: true,
	}
	creds, status, err := enrollOnce(context.Background(), srv.Client(), cfg, "v2.11.9")
	if err != nil {
		t.Fatalf("enrollOnce failed: %v", err)
	}
	if status != "active" || creds.APIKey != "sk_node_test123" {
		t.Fatalf("unexpected enroll result: creds=%+v status=%q", creds, status)
	}
	rawTags, ok := received["tags"].([]any)
	if !ok || len(rawTags) != 2 || rawTags[0] != "web-edge" || rawTags[1] != "dmz" {
		t.Fatalf("expected tags [web-edge dmz] in enroll request, got %#v", received["tags"])
	}

	// Empty tags must be omitted cleanly
	received = nil
	cfg.NodeTags = nil
	if _, _, err := enrollOnce(context.Background(), srv.Client(), cfg, "v2.11.9"); err != nil {
		t.Fatalf("enrollOnce without tags failed: %v", err)
	}
	if _, exists := received["tags"]; exists {
		t.Fatalf("expected tags to be omitted when empty, got %#v", received["tags"])
	}
}
