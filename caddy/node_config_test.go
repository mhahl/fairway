package fairway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func statusHandler(code int) caddyhttp.Handler {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(code)
		return nil
	})
}

func boolPtr(v bool) *bool          { return &v }
func intPtr(v int) *int             { return &v }
func floatPtr(v float64) *float64   { return &v }
func strPtr(v string) *string       { return &v }

func TestRuntimeNodeConfigMatchers(t *testing.T) {
	rc := BuildRuntimeNodeConfig(NodeConfigPayload{
		ConfigETag: "abc1234567890def",
		Config: NodeConfigSettings{
			BypassPaths:    []string{"/healthz", "/webhooks/*", "/api/*/public"},
			IgnoreLogPaths: []string{"/api/ping", "/live/*"},
			BypassHosts:    []string{"internal.example.com", "*.corp.local"},
		},
	})

	if !rc.ShouldBypass("app.example.com", "/healthz") {
		t.Fatal("expected exact bypass path /healthz to match")
	}
	if !rc.ShouldBypass("app.example.com", "/webhooks/stripe/v1") {
		t.Fatal("expected prefix bypass path /webhooks/* to match")
	}
	if !rc.ShouldBypass("app.example.com", "/webhooks") {
		t.Fatal("expected prefix bypass base /webhooks to match /webhooks/*")
	}
	if !rc.ShouldBypass("app.example.com", "/api/v2/public") {
		t.Fatal("expected wildcard bypass path /api/*/public to match")
	}
	if rc.ShouldBypass("app.example.com", "/api/v2/private") {
		t.Fatal("did not expect /api/v2/private to bypass")
	}
	if !rc.ShouldBypass("internal.example.com", "/anything") {
		t.Fatal("expected exact bypass host to match")
	}
	if !rc.ShouldBypass("grafana.corp.local", "/anything") {
		t.Fatal("expected wildcard bypass host *.corp.local to match")
	}
	if rc.ShouldBypass("corp.local", "/anything") {
		t.Fatal("did not expect apex corp.local to match *.corp.local")
	}

	if !rc.ShouldIgnoreLog("/api/ping") {
		t.Fatal("expected /api/ping to ignore routine allow logs")
	}
	if !rc.ShouldIgnoreLog("/live/status") {
		t.Fatal("expected /live/status to match /live/*")
	}
	if rc.ShouldIgnoreLog("/login") {
		t.Fatal("did not expect /login to ignore logs")
	}
}

func TestMiddlewareHonorsCentralNodeConfigOverrides(t *testing.T) {
	app := &App{
		cfg: Config{
			BlockMode:       "plain",
			BlockStatus:     http.StatusForbidden,
			DryRun:          false,
			LogStaticAssets: true,
		},
		eventsCh:         make(chan AccessEvent, 32),
		priorityEventsCh: make(chan AccessEvent, 32),
	}
	st := BuildMatcherState(SyncPayload{
		ETag: "e1",
		Decisions: DecisionsPayload{
			IPs: []string{"203.0.113.9"},
		},
	})
	app.state.Store(st)
	app.runtimeCfg.Store(BuildRuntimeNodeConfig(NodeConfigPayload{
		ConfigETag: "cfg1",
		Config: NodeConfigSettings{
			BlockStatus:        intPtr(http.StatusUnavailableForLegalReasons),
			BypassPaths:        []string{"/healthz"},
			IgnoreLogPaths:     []string{"/api/ping"},
			AllowLogSampleRate: floatPtr(0.0),
		},
	}))

	m := &Middleware{app: app}
	next := statusHandler(http.StatusOK)

	// 1. Bypassed path skips even banned IP and emits no event
	reqBypass := httptest.NewRequest(http.MethodGet, "https://app.example.com/healthz", nil)
	reqBypass.RemoteAddr = "203.0.113.9:1234"
	recBypass := httptest.NewRecorder()
	if err := m.ServeHTTP(recBypass, reqBypass, next); err != nil {
		t.Fatalf("ServeHTTP bypass err: %v", err)
	}
	if recBypass.Code != http.StatusOK {
		t.Fatalf("expected 200 on bypass path, got %d", recBypass.Code)
	}
	if len(app.eventsCh) != 0 || len(app.priorityEventsCh) != 0 {
		t.Fatalf("expected 0 events on bypass path")
	}

	// 2. Banned IP on non-bypass path gets overridden 451 block_status
	reqBan := httptest.NewRequest(http.MethodGet, "https://app.example.com/secret", nil)
	reqBan.RemoteAddr = "203.0.113.9:1234"
	recBan := httptest.NewRecorder()
	if err := m.ServeHTTP(recBan, reqBan, next); err != nil {
		t.Fatalf("ServeHTTP ban err: %v", err)
	}
	if recBan.Code != http.StatusUnavailableForLegalReasons {
		t.Fatalf("expected overridden 451 block status, got %d", recBan.Code)
	}
	if len(app.priorityEventsCh) != 1 {
		t.Fatalf("expected 1 priority security event even when allow_log_sample_rate=0, got %d", len(app.priorityEventsCh))
	}
	<-app.priorityEventsCh

	// 3. Routine allow request on clean IP is suppressed by sample_rate=0 & ignore_log_paths
	reqAllow := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/ping", nil)
	reqAllow.RemoteAddr = "198.51.100.5:1234"
	recAllow := httptest.NewRecorder()
	if err := m.ServeHTTP(recAllow, reqAllow, next); err != nil {
		t.Fatalf("ServeHTTP allow err: %v", err)
	}
	if recAllow.Code != http.StatusOK {
		t.Fatalf("expected 200 on clean IP, got %d", recAllow.Code)
	}
	if len(app.eventsCh) != 0 {
		t.Fatalf("expected routine allow log to be suppressed, got %d", len(app.eventsCh))
	}

	// 4. 404 error on clean IP is still logged even when allow_log_sample_rate=0
	req404 := httptest.NewRequest(http.MethodGet, "https://app.example.com/missing", nil)
	req404.RemoteAddr = "198.51.100.5:1234"
	rec404 := httptest.NewRecorder()
	if err := m.ServeHTTP(rec404, req404, statusHandler(http.StatusNotFound)); err != nil {
		t.Fatalf("ServeHTTP 404 err: %v", err)
	}
	if len(app.eventsCh) != 1 {
		t.Fatalf("expected 404 event to still be logged, got %d", len(app.eventsCh))
	}
}

func TestSyncFetchesNodeConfigOnETagChange(t *testing.T) {
	var cfgFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/sync":
			w.Header().Set("ETag", `"fleet1"`)
			w.Header().Set("X-Fairway-Config-ETag", `"cfg_v2"`)
			if r.Header.Get("If-None-Match") == `"fleet1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(SyncPayload{ETag: "fleet1"})
		case "/api/v1/nodes/me/config":
			cfgFetches.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Fairway-Config-ETag", `"cfg_v2"`)
			_ = json.NewEncoder(w).Encode(NodeConfigPayload{
				ConfigETag: "cfg_v2",
				Config: NodeConfigSettings{
					DryRun:           boolPtr(true),
					BlockMode:        strPtr("plain"),
					SyncIntervalSec:  intPtr(30),
					FlushIntervalSec: intPtr(2),
					EventBatchMax:    intPtr(500),
					BypassPaths:      []string{"/healthz"},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	app := &App{
		cfg: Config{
			CentralURL:    srv.URL,
			SyncInterval:  15 * time.Second,
			FlushInterval: 5 * time.Second,
			BlockMode:     "html",
			BlockStatus:   403,
		},
		dataDir:    dir,
		httpClient: srv.Client(),
	}
	app.setCredentials(&Credentials{NodeID: "nd_1", APIKey: "sk_node_test"})

	// First sync fetches both snapshot and node config
	if status, err := app.syncOnce(context.Background()); err != nil || status != http.StatusOK {
		t.Fatalf("first sync failed: status=%d err=%v", status, err)
	}
	if cfgFetches.Load() != 1 {
		t.Fatalf("expected 1 config fetch, got %d", cfgFetches.Load())
	}
	eff := app.effectiveConfig()
	if !eff.DryRun || eff.BlockMode != "plain" || eff.SyncInterval != 30*time.Second || eff.FlushInterval != 2*time.Second || eff.EventBatchMax != 500 {
		t.Fatalf("unexpected effective config: %+v", eff)
	}

	// Second sync sees matching X-Fairway-Config-ETag -> 0 additional config fetches
	if status, err := app.syncOnce(context.Background()); err != nil || status != http.StatusNotModified {
		t.Fatalf("second sync failed: status=%d err=%v", status, err)
	}
	if cfgFetches.Load() != 1 {
		t.Fatalf("expected no additional config fetch when ETag matches, got %d", cfgFetches.Load())
	}

	// Disk persistence survives restart
	app2 := &App{cfg: app.cfg, dataDir: dir}
	if !app2.loadCachedNodeConfig() {
		t.Fatal("expected cached node_config.json to load")
	}
	if rc := app2.runtimeCfg.Load(); rc == nil || rc.ETag != "cfg_v2" || !rc.ShouldBypass("a.com", "/healthz") {
		t.Fatalf("unexpected reloaded runtime config: %+v", rc)
	}
}
