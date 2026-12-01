package sarissa

import (
	"compress/gzip"
	"context"
	"encoding/json"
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

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestValidateCentralURL(t *testing.T) {
	cases := []struct {
		url      string
		insecure bool
		wantErr  bool
	}{
		{"https://sarissa.example.com", false, false},
		{"http://127.0.0.1:5000", false, false},
		{"http://10.0.0.5:5000", false, false},
		{"http://172.16.5.10:5000", false, false},
		{"http://192.168.1.50:5000", false, false},
		{"http://100.100.1.5:5000", false, false},
		{"http://[fd00::1]:5000", false, false},
		{"http://localhost:5000", false, false},
		{"http://sarissa-central:5000", false, false},
		{"http://8.8.8.8:5000", false, true},
		{"http://sarissa.example.com", false, true},
		{"http://sarissa.example.com", true, false},
		{"ftp://sarissa.example.com", false, true},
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
		ETag:           "v1-test",
		TrustedProxies: []string{"173.245.48.0/20", "10.0.0.0/8"},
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

	// 3. Trusted proxy with multi-hop X-Forwarded-For -> right-to-left skipping trusted proxies
	r3 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r3.RemoteAddr = "10.0.0.5:8080"
	r3.Header.Set("X-Forwarded-For", "8.8.8.8, 198.51.100.42, 173.245.49.1")
	if got := resolveClientIP(r3, state); got != netip.MustParseAddr("198.51.100.42") {
		t.Fatalf("XFF right-to-left failed: got %v, want 198.51.100.42", got)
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
	if !strings.Contains(recHTML.Body.String(), "sr-") || strings.Contains(recHTML.Body.String(), "Secret Internal Rule Name") {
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
	if err := json.Unmarshal(recJSON.Body.Bytes(), &j); err != nil || !strings.HasPrefix(j["ref"], "sr-") {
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
	credFile := filepath.Join(dataDir, "sarissa", "credentials.json")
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
