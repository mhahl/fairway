package fairway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBypassPathsRejectTraversalAndEncoding(t *testing.T) {
	rc := BuildRuntimeNodeConfig(NodeConfigPayload{
		ConfigETag: "cfg-sec-1",
		Config: NodeConfigSettings{
			BypassPaths:    []string{"/health/*"},
			IgnoreLogPaths: []string{"/metrics/*"},
		},
	})

	if !rc.ShouldBypass("app.example.com", "/health/live") {
		t.Fatalf("expected clean /health/live to bypass")
	}

	bypassAttacks := []string{
		"/health/../admin/secret",
		"/health/%2e%2e/admin",
		"/health/live;.css",
		"/health//admin",
	}
	for _, raw := range bypassAttacks {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+raw, nil)
		if rc.ShouldBypassRequest("app.example.com", req) {
			t.Fatalf("traversal/encoded path %q must NOT match bypass_paths", raw)
		}
		if rc.ShouldBypass("app.example.com", raw) {
			t.Fatalf("string ShouldBypass must reject suspicious path %q", raw)
		}
	}

	reqIgnoreAttack := httptest.NewRequest(http.MethodGet, "https://app.example.com/metrics/../admin", nil)
	if rc.ShouldIgnoreLogRequest(reqIgnoreAttack) {
		t.Fatalf("traversal path must NOT match ignore_log_paths")
	}
}

func TestAllowRuleAndNegateRuleBlockTraversalAndMultiHeaderSmuggling(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "etag-sec-rules",
		URLRules: []URLRulePayload{
			{
				ID:        "allow_public",
				Name:      "Allow Public",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/public/"},
				Action:    "allow",
			},
			{
				ID:        "block_admin",
				Name:      "Block Admin",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/admin"},
				Action:    "block",
			},
			{
				ID:        "negate_api_only",
				Name:      "Must Start With /v1/",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/v1/"},
				Negate:    true,
				Action:    "block",
			},
		},
	})

	// Traversal pretending to be under /public/ must NOT hit allow_public; it must hit block_admin.
	reqAllowBypass := httptest.NewRequest(http.MethodGet, "https://app.example.com/public/../admin/secret", nil)
	rule, matched := state.MatchURLRuleWithContext(reqAllowBypass, netip.MustParseAddr("203.0.113.5"), 1000, nil)
	if !matched || rule.ID != "block_admin" {
		t.Fatalf("expected block_admin on /public/../admin/secret, got matched=%v rule=%q", matched, rule.ID)
	}

	// Clean /public/file must still be allowed.
	reqCleanPublic := httptest.NewRequest(http.MethodGet, "https://app.example.com/public/logo.png", nil)
	ruleClean, matchedClean := state.MatchURLRuleWithContext(reqCleanPublic, netip.MustParseAddr("203.0.113.5"), 1000, nil)
	if !matchedClean || ruleClean.ID != "allow_public" {
		t.Fatalf("expected allow_public on clean /public/logo.png, got matched=%v rule=%q", matchedClean, ruleClean.ID)
	}

	// Negated path rule: /v1/../other has raw prefix /v1/ but canonical /other -> must still be blocked.
	reqNegBypass := httptest.NewRequest(http.MethodGet, "https://app.example.com/v1/../other", nil)
	ruleNeg, matchedNeg := state.MatchURLRuleWithContext(reqNegBypass, netip.MustParseAddr("203.0.113.5"), 1000, nil)
	if !matchedNeg || ruleNeg.ID != "negate_api_only" {
		t.Fatalf("expected negate_api_only to block /v1/../other, got matched=%v rule=%q", matchedNeg, ruleNeg.ID)
	}

	// Negated header rule: sending one valid and one invalid X-Api-Key must NOT evade block.
	stateHdr := BuildMatcherState(SyncPayload{
		ETag: "etag-hdr-neg",
		URLRules: []URLRulePayload{
			{
				ID:         "require_valid_key",
				Name:       "Require Valid Key",
				Target:     "header",
				HeaderName: "X-Api-Key",
				MatchType:  "exact",
				Patterns:   []string{"good-key"},
				Negate:     true,
				Action:     "block",
			},
		},
	})
	reqSmuggle := httptest.NewRequest(http.MethodGet, "https://app.example.com/data", nil)
	reqSmuggle.Header.Add("X-Api-Key", "good-key")
	reqSmuggle.Header.Add("X-Api-Key", "evil-key")
	ruleHdr, matchedHdr := stateHdr.MatchURLRuleWithContext(reqSmuggle, netip.MustParseAddr("203.0.113.5"), 1000, nil)
	if !matchedHdr || ruleHdr.ID != "require_valid_key" {
		t.Fatalf("dual header smuggling must NOT bypass negated header rule, got matched=%v rule=%q", matchedHdr, ruleHdr.ID)
	}
}

func TestSemicolonPathParamDoesNotBypassPowStaticExemption(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/admin/secret;.css", nil)
	if isPowExemptByLists(req, true, nil, nil) {
		t.Fatalf("semicolon path param /admin/secret;.css must NOT be exempted as static asset")
	}
}

func TestOversizedQueryPayloadPast64KiBStillDetected(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "etag-tail",
		URLRules: []URLRulePayload{
			{
				ID:        "sqli_query",
				Name:      "SQLi Query",
				Target:    "query",
				MatchType: "contains_ci",
				Patterns:  []string{"union select"},
				Action:    "block",
			},
		},
	})
	padding := strings.Repeat("a", 70000)
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/search?p="+padding+"&q=union%20select%201", nil)
	rule, matched := state.MatchURLRuleWithContext(req, netip.MustParseAddr("203.0.113.5"), 1000, nil)
	if !matched || rule.ID != "sqli_query" {
		t.Fatalf("expected oversized query tail payload to match sqli_query, got matched=%v", matched)
	}
}

func TestChunkedZeroByteContentLengthRuleEnforced(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "etag-zero-body",
		URLRules: []URLRulePayload{
			{
				ID:        "no_body_on_get",
				Name:      "Disallow Body",
				Target:    "content_length",
				MatchType: "exact",
				Patterns:  []string{"> 0"},
				Methods:   []string{"POST"},
				Action:    "block",
			},
		},
	})

	req := httptest.NewRequest(http.MethodPost, "https://app.example.com/submit", strings.NewReader("payload"))
	req.ContentLength = -1 // Simulate chunked / streamed H2 body
	limit, hasLimit := state.MaxBodyBytesLimit(req, netip.MustParseAddr("203.0.113.5"), 1000)
	if !hasLimit || limit != 0 {
		t.Fatalf("expected MaxBodyBytesLimit=(0, true) for > 0 rule, got (%d, %v)", limit, hasLimit)
	}

	rec := httptest.NewRecorder()
	limited := http.MaxBytesReader(rec, req.Body, limit)
	if _, err := io.ReadAll(limited); err == nil {
		t.Fatalf("expected MaxBytesReader with 0-byte limit to reject non-empty chunked body")
	}
}

func TestScenarioChallengeDifficultySyncedAndEnforced(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "etag-sc-diff",
		Decisions: DecisionsPayload{
			ChallengeIPs:          []string{"203.0.113.77"},
			ChallengeDifficulties: map[string]int{"203.0.113.77": 6},
		},
		Pow: &PowConfigPayload{
			Secret:            strings.Repeat("ab", 32),
			DefaultDifficulty: 3,
			CookieTTLSec:      3600,
			ChallengeTTLSec:   300,
		},
	})

	ip := netip.MustParseAddr("203.0.113.77")
	if got := state.ChallengeDifficultyFor(ip); got != 6 {
		t.Fatalf("ChallengeDifficultyFor(%s) = %d, want 6", ip, got)
	}

	app := &App{
		cfg:         Config{BlockStatus: http.StatusForbidden, BlockMode: "html"},
		localBans:   newLocalBanCache(time.Minute),
		rateLimiter: newEdgeRateLimiter(),
		powReplay:   newPowReplayCache(),
	}
	app.state.Store(state)
	m := &Middleware{app: app}

	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil)
	req.RemoteAddr = "203.0.113.77:5555"
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	_ = m.ServeHTTP(rec, req, statusHandler(http.StatusOK))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 HTML challenge response, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"difficulty":6`) {
		t.Fatalf("expected scenario difficulty 6 in challenge HTML config, got %q", rec.Body.String())
	}
}

func TestPowVerifyIPv648RateLimitAndTightInteractionTiming(t *testing.T) {
	// Tight interaction timing rejects spoofed elapsed_ms far beyond server elapsed time.
	err := validatePowInteractionMetaWithServerTime(&powInteractionMeta{
		Trusted:     true,
		Visible:     true,
		Interaction: "pointer",
		ElapsedMs:   15000,
	}, 1000, 1000)
	if err == nil {
		t.Fatalf("expected spoofed 15s elapsed_ms at 0s server elapsed time to be rejected")
	}

	// Verify IPv6 /48 rate limit prevents rotating /64s within a single /48 to flood verify.
	app := &App{
		rateLimiter:        newEdgeRateLimiter(),
		powReplay:          newPowReplayCache(),
		ephemeralPowSecret: []byte("0123456789abcdef0123456789abcdef"),
	}
	for i := 0; i < powVerifyRateLimitV648Max; i++ {
		ip := netip.MustParseAddr("2001:db8:abcd:" + string(rune('a'+(i%6))) + "::1")
		// Build distinct /64 addresses within 2001:db8:abcd::/48
		b := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, byte(i >> 8), byte(i & 0xff), 0, 0, 0, 0, 0, 0, 0, 1}
		ip = netip.AddrFrom16(b)
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com"+powVerifyPath, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		app.handlePowVerify(rec, req, nil, ip, ip.String(), "app.example.com", "UA", 2000)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("unexpected 429 at request %d before /48 cap", i)
		}
	}
	bOver := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0xff, 0xfe, 0, 0, 0, 0, 0, 0, 0, 1}
	ipOver := netip.AddrFrom16(bOver)
	reqOver := httptest.NewRequest(http.MethodPost, "https://app.example.com"+powVerifyPath, strings.NewReader(`{}`))
	reqOver.Header.Set("Content-Type", "application/json")
	recOver := httptest.NewRecorder()
	app.handlePowVerify(recOver, reqOver, nil, ipOver, ipOver.String(), "app.example.com", "UA", 2000)
	if recOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 once IPv6 /48 cap (%d) is exceeded, got %d", powVerifyRateLimitV648Max, recOver.Code)
	}
}

func TestAppLifecycleConcurrentEnsureStartedAndStop(t *testing.T) {
	app := &App{
		cfg:              Config{SyncInterval: time.Hour, FlushInterval: time.Hour},
		eventsCh:         make(chan AccessEvent, 8),
		priorityEventsCh: make(chan AccessEvent, 8),
		httpClient:       &http.Client{Timeout: time.Second},
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			app.ensureStarted()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = app.Stop()
	}()
	wg.Wait()
	_ = app.Stop()
	// Calling ensureStarted after Stop must be a safe no-op.
	app.ensureStarted()
}

func TestFlusherDrainsPriorityEventsAfterContextCancel(t *testing.T) {
	var received int
	var mu sync.Mutex
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	app := &App{
		cfg:              Config{CentralURL: ts.URL, FlushInterval: time.Hour},
		eventsCh:         make(chan AccessEvent, 16),
		priorityEventsCh: make(chan AccessEvent, 16),
		httpClient:       ts.Client(),
	}
	app.setCredentials(&Credentials{NodeID: "nd_1", APIKey: "sk_test", CentralURL: ts.URL})

	ctx, cancel := context.WithCancel(context.Background())
	// Queue priority events and cancel before runFlusher enters its loop.
	app.priorityEventsCh <- AccessEvent{Ts: 1000, IP: "203.0.113.9", Action: "blocked", Path: "/wp-login.php"}
	cancel()
	app.runFlusher(ctx)

	mu.Lock()
	got := received
	mu.Unlock()
	if got == 0 {
		t.Fatalf("expected canceled flusher to drain priority events using drainCtx, got 0 posts")
	}
}
