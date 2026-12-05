package fairway

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type hijackRecorder struct {
	*httptest.ResponseRecorder
	hijacked bool
	closed   bool
}

type fakeCloseConn struct {
	net.Conn
	onClose func()
}

func (f *fakeCloseConn) Close() error {
	if f.onClose != nil {
		f.onClose()
	}
	return nil
}

func (h *hijackRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	c := &fakeCloseConn{onClose: func() { h.closed = true }}
	return c, bufio.NewReadWriter(bufio.NewReader(strings.NewReader("")), bufio.NewWriter(bytes.NewBuffer(nil))), nil
}

func TestAdvancedRulesAllowAndBlockPrecedenceAndStatus(t *testing.T) {
	secretHex := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	app := &App{
		cfg:                Config{BlockMode: "plain", BlockStatus: 403, LogStaticAssets: true},
		localBans:          newLocalBanCache(localInstantBanTTL),
		rateLimiter:        newEdgeRateLimiter(),
		powReplay:          newPowReplayCache(),
		ephemeralPowSecret: bytes.Repeat([]byte{0x11}, 32),
		eventsCh:           make(chan AccessEvent, 64),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag: "v1-adv",
		Decisions: DecisionsPayload{
			ChallengeIPs: []string{"198.51.100.50"},
		},
		URLRules: []URLRulePayload{
			{
				ID:        "rule_ban_admin",
				Name:      "Ban admin",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/admin"},
				Action:    "instant_ban",
			},
			{
				ID:           "rule_allow_webhook",
				Name:         "Allow admin webhook with secret header",
				Target:       "header",
				HeaderName:   "X-Webhook-Secret",
				MatchType:    "exact",
				Patterns:     []string{"topsecret"},
				IncludePaths: []string{"/admin/webhook"},
				Action:       "allow",
			},
			{
				ID:          "rule_block_404",
				Name:        "Block reject-only with 404",
				Target:      "path",
				MatchType:   "prefix",
				Patterns:    []string{"/hidden"},
				Action:      "block",
				BlockStatus: 404,
			},
			{
				ID:          "rule_drop_444",
				Name:        "Drop connection with 444",
				Target:      "path",
				MatchType:   "prefix",
				Patterns:    []string{"/drop"},
				Action:      "block",
				BlockStatus: 444,
			},
		},
		Pow: &PowConfigPayload{
			Secret:            secretHex,
			DefaultDifficulty: 2,
			CookieTTLSec:      3600,
			ChallengeTTLSec:   300,
			Policies: []PowPolicyPayload{
				{
					ID:           "pol_all",
					Name:         "Global Shield",
					Difficulty:   2,
					IncludeHosts: []string{"example.com"},
				},
			},
		},
	}))

	m := &Middleware{app: app}
	nextOK := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})

	// 1. allow rule outranks instant_ban AND bypasses PoW policy + ChallengeIP decision
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodPost, "https://example.com/admin/webhook", nil)
	req1.RemoteAddr = "198.51.100.50:4321"
	req1.Header.Set("X-Webhook-Secret", "topsecret")
	if err := m.ServeHTTP(rec1, req1, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected allow rule to bypass ban and challenge, got status %d", rec1.Code)
	}
	ev1 := <-app.eventsCh
	if ev1.Action != "rule_allow" || ev1.RuleID != "rule_allow_webhook" {
		t.Fatalf("expected rule_allow event for rule_allow_webhook, got action=%q rule=%q", ev1.Action, ev1.RuleID)
	}

	// 2. block rule rejects with custom 404 status and does NOT add client IP to localBans
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://other.example.net/hidden/page", nil)
	req2.RemoteAddr = "198.51.100.60:4321"
	if err := m.ServeHTTP(rec2, req2, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("expected block rule custom status 404, got %d", rec2.Code)
	}
	ev2 := <-app.eventsCh
	if ev2.Action != "blocked" || ev2.Status != 404 || ev2.RuleID != "rule_block_404" {
		t.Fatalf("unexpected block event: %+v", ev2)
	}
	if app.localBans.IsBanned(netip.MustParseAddr("198.51.100.60"), time.Now().Unix()) {
		t.Fatal("block (reject-only) rule must NOT add client IP to localBans")
	}
	// Follow-up request to normal path from same IP must succeed
	rec2b := httptest.NewRecorder()
	req2b := httptest.NewRequest(http.MethodGet, "https://other.example.net/ok", nil)
	req2b.RemoteAddr = "198.51.100.60:4321"
	if err := m.ServeHTTP(rec2b, req2b, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec2b.Code != http.StatusOK {
		t.Fatalf("follow-up request after reject-only block should pass, got %d", rec2b.Code)
	}
	<-app.eventsCh

	// 3. block_status 444 hijacks and closes TCP connection when supported
	hrec := &hijackRecorder{ResponseRecorder: httptest.NewRecorder()}
	req3 := httptest.NewRequest(http.MethodGet, "https://other.example.net/drop", nil)
	req3.RemoteAddr = "198.51.100.61:4321"
	if err := m.ServeHTTP(hrec, req3, nextOK); err != nil {
		t.Fatal(err)
	}
	if !hrec.hijacked || !hrec.closed {
		t.Fatalf("expected 444 to hijack and close connection, hijacked=%v closed=%v", hrec.hijacked, hrec.closed)
	}
	ev3 := <-app.eventsCh
	if ev3.Status != 444 || ev3.RuleID != "rule_drop_444" {
		t.Fatalf("unexpected 444 event: %+v", ev3)
	}

	// 4. 444 fallback when ResponseWriter does not implement http.Hijacker
	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodGet, "https://other.example.net/drop", nil)
	req4.RemoteAddr = "198.51.100.62:4321"
	if err := m.ServeHTTP(rec4, req4, nextOK); err != nil {
		t.Fatal(err)
	}
	if rec4.Code != 444 || rec4.Header().Get("Connection") != "close" {
		t.Fatalf("expected 444 fallback with Connection: close, got code=%d conn=%q", rec4.Code, rec4.Header().Get("Connection"))
	}
	<-app.eventsCh
}

func TestAdvancedRulesGeoASNAndCIDRScoping(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-geo",
		GeoCIDRs: map[string][]string{
			"AU": {"1.0.0.0/24"},
			"CN": {"203.0.113.0/24"},
		},
		ASNCIDRs: map[string][]string{
			"AS13335": {"1.0.0.0/24"},
			"AS64512": {"198.51.100.0/24"},
		},
		URLRules: []URLRulePayload{
			{
				ID:               "rule_geo_admin_only_au",
				Target:           "path",
				MatchType:        "prefix",
				Patterns:         []string{"/admin"},
				ExcludeCountries: []string{"AU"},
				Action:           "block",
			},
			{
				ID:          "rule_asn_block",
				Target:      "path",
				MatchType:   "prefix",
				Patterns:    []string{"/api"},
				IncludeASNs: []string{"AS64512"},
				Action:      "block",
			},
			{
				ID:           "rule_cidr_only",
				Target:       "path",
				MatchType:    "prefix",
				Patterns:     []string{"/internal"},
				IncludeCIDRs: []string{"192.0.2.0/24"},
				ExcludeCIDRs: []string{"192.0.2.10/32"},
				Action:       "block",
			},
		},
	})

	now := time.Now().Unix()

	// AU IP accessing /admin is excluded -> no match
	rAdmin := httptest.NewRequest(http.MethodGet, "https://example.com/admin", nil)
	if _, matched := state.MatchURLRuleWithContext(rAdmin, netip.MustParseAddr("1.0.0.1"), now, nil); matched {
		t.Fatal("AU IP should be excluded from rule_geo_admin_only_au")
	}
	// CN IP accessing /admin -> matched
	if rule, matched := state.MatchURLRuleWithContext(rAdmin, netip.MustParseAddr("203.0.113.5"), now, nil); !matched || rule.ID != "rule_geo_admin_only_au" {
		t.Fatalf("expected CN IP to match rule_geo_admin_only_au, got matched=%v rule=%q", matched, rule.ID)
	}

	// ASN include matching
	rAPI := httptest.NewRequest(http.MethodGet, "https://example.com/api/v1", nil)
	if rule, matched := state.MatchURLRuleWithContext(rAPI, netip.MustParseAddr("198.51.100.25"), now, nil); !matched || rule.ID != "rule_asn_block" {
		t.Fatalf("expected AS64512 IP to match rule_asn_block, got matched=%v rule=%q", matched, rule.ID)
	}
	if _, matched := state.MatchURLRuleWithContext(rAPI, netip.MustParseAddr("1.0.0.1"), now, nil); matched {
		t.Fatal("AS13335 IP should not match AS64512 rule")
	}

	// CIDR include + exclude exception
	rInt := httptest.NewRequest(http.MethodGet, "https://example.com/internal/status", nil)
	if _, matched := state.MatchURLRuleWithContext(rInt, netip.MustParseAddr("192.0.2.10"), now, nil); matched {
		t.Fatal("excluded CIDR 192.0.2.10/32 should not match")
	}
	if rule, matched := state.MatchURLRuleWithContext(rInt, netip.MustParseAddr("192.0.2.20"), now, nil); !matched || rule.ID != "rule_cidr_only" {
		t.Fatalf("expected 192.0.2.20 to match rule_cidr_only, got matched=%v rule=%q", matched, rule.ID)
	}
}

func TestAdvancedRulesPathScopeMissingAndNegate(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-scope",
		URLRules: []URLRulePayload{
			{
				ID:           "rule_missing_ua_login",
				Target:       "user_agent",
				MatchType:    "missing",
				IncludePaths: []string{"/login"},
				ExcludePaths: []string{"/login/health"},
				Action:       "block",
			},
			{
				ID:           "rule_require_api_key",
				Target:       "header",
				HeaderName:   "X-API-Key",
				MatchType:    "exact",
				Negate:       true,
				Patterns:     []string{"valid-key"},
				IncludePaths: []string{"/private"},
				Action:       "block",
			},
		},
	})
	now := time.Now().Unix()

	// Path traversal normalized to /login matches missing UA
	rLogin := httptest.NewRequest(http.MethodPost, "https://example.com/public/../login", nil)
	if rule, matched := state.MatchURLRuleWithContext(rLogin, netip.MustParseAddr("198.51.100.1"), now, nil); !matched || rule.ID != "rule_missing_ua_login" {
		t.Fatalf("expected missing UA on /public/../login to match, got matched=%v rule=%q", matched, rule.ID)
	}
	// Excluded subpath does not match
	rHealth := httptest.NewRequest(http.MethodGet, "https://example.com/login/health", nil)
	if _, matched := state.MatchURLRuleWithContext(rHealth, netip.MustParseAddr("198.51.100.1"), now, nil); matched {
		t.Fatal("excluded path /login/health should not match")
	}
	// With UA present, missing does not match
	rLoginUA := httptest.NewRequest(http.MethodPost, "https://example.com/login", nil)
	rLoginUA.Header.Set("User-Agent", "Mozilla/5.0")
	if _, matched := state.MatchURLRuleWithContext(rLoginUA, netip.MustParseAddr("198.51.100.1"), now, nil); matched {
		t.Fatal("non-empty User-Agent should not match missing rule")
	}

	// Negate: missing or wrong X-API-Key on /private matches; exact valid-key does NOT match
	rPrivBad := httptest.NewRequest(http.MethodGet, "https://example.com/private/data", nil)
	rPrivBad.Header.Set("X-API-Key", "wrong")
	if rule, matched := state.MatchURLRuleWithContext(rPrivBad, netip.MustParseAddr("198.51.100.1"), now, nil); !matched || rule.ID != "rule_require_api_key" {
		t.Fatalf("expected negated header rule to match wrong key, got matched=%v rule=%q", matched, rule.ID)
	}
	rPrivOK := httptest.NewRequest(http.MethodGet, "https://example.com/private/data", nil)
	rPrivOK.Header.Set("X-API-Key", "valid-key")
	if _, matched := state.MatchURLRuleWithContext(rPrivOK, netip.MustParseAddr("198.51.100.1"), now, nil); matched {
		t.Fatal("valid X-API-Key should not trigger negated rule")
	}
}

func TestAdvancedRulesProtocolContentLengthAndCookie(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-meta",
		URLRules: []URLRulePayload{
			{
				ID:        "rule_http10",
				Target:    "http_version",
				MatchType: "exact",
				Patterns:  []string{"HTTP/1.0"},
				Action:    "block",
			},
			{
				ID:           "rule_big_upload",
				Target:       "content_length",
				MatchType:    "exact",
				Patterns:     []string{">1024"},
				IncludePaths: []string{"/upload"},
				Action:       "block",
			},
			{
				ID:           "rule_missing_cl_post",
				Target:       "content_length",
				MatchType:    "missing",
				Methods:      []string{"POST"},
				IncludePaths: []string{"/strict-post"},
				Action:       "block",
			},
			{
				ID:           "rule_missing_session_cookie",
				Target:       "cookie",
				HeaderName:   "session",
				MatchType:    "missing",
				IncludePaths: []string{"/dashboard"},
				Action:       "block",
			},
			{
				ID:           "rule_bad_session_cookie",
				Target:       "cookie",
				HeaderName:   "session",
				MatchType:    "prefix",
				Patterns:     []string{"evil_"},
				IncludePaths: []string{"/dashboard"},
				Action:       "instant_ban",
			},
		},
	})
	now := time.Now().Unix()
	ip := netip.MustParseAddr("198.51.100.7")

	// HTTP/1.0 matches, HTTP/1.1 does not
	r10 := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r10.Proto = "HTTP/1.0"
	if rule, matched := state.MatchURLRuleWithContext(r10, ip, now, nil); !matched || rule.ID != "rule_http10" {
		t.Fatalf("expected HTTP/1.0 match, got matched=%v rule=%q", matched, rule.ID)
	}

	// Content-Length > 1024 via header (without buffering body)
	rBig := httptest.NewRequest(http.MethodPost, "https://example.com/upload", nil)
	rBig.Header.Set("Content-Length", "4096")
	if rule, matched := state.MatchURLRuleWithContext(rBig, ip, now, nil); !matched || rule.ID != "rule_big_upload" {
		t.Fatalf("expected content_length >1024 match, got matched=%v rule=%q", matched, rule.ID)
	}
	rSmall := httptest.NewRequest(http.MethodPost, "https://example.com/upload", nil)
	rSmall.Header.Set("Content-Length", "512")
	if _, matched := state.MatchURLRuleWithContext(rSmall, ip, now, nil); matched {
		t.Fatal("content_length 512 should not match >1024")
	}

	// Missing Content-Length on POST
	rNoCL := httptest.NewRequest(http.MethodPost, "https://example.com/strict-post", nil)
	if rule, matched := state.MatchURLRuleWithContext(rNoCL, ip, now, nil); !matched || rule.ID != "rule_missing_cl_post" {
		t.Fatalf("expected missing Content-Length match, got matched=%v rule=%q", matched, rule.ID)
	}
	rZeroCL := httptest.NewRequest(http.MethodPost, "https://example.com/strict-post", nil)
	rZeroCL.Header.Set("Content-Length", "0")
	if _, matched := state.MatchURLRuleWithContext(rZeroCL, ip, now, nil); matched {
		t.Fatal("explicit Content-Length: 0 should not match missing")
	}

	// Named cookie missing vs prefix match
	rNoCookie := httptest.NewRequest(http.MethodGet, "https://example.com/dashboard", nil)
	if rule, matched := state.MatchURLRuleWithContext(rNoCookie, ip, now, nil); !matched || rule.ID != "rule_missing_session_cookie" {
		t.Fatalf("expected missing session cookie match, got matched=%v rule=%q", matched, rule.ID)
	}
	rEvilCookie := httptest.NewRequest(http.MethodGet, "https://example.com/dashboard", nil)
	rEvilCookie.AddCookie(&http.Cookie{Name: "session", Value: "evil_token"})
	if rule, matched := state.MatchURLRuleWithContext(rEvilCookie, ip, now, nil); !matched || rule.ID != "rule_bad_session_cookie" {
		t.Fatalf("expected evil session cookie match, got matched=%v rule=%q", matched, rule.ID)
	}
	rGoodCookie := httptest.NewRequest(http.MethodGet, "https://example.com/dashboard", nil)
	rGoodCookie.AddCookie(&http.Cookie{Name: "session", Value: "good_token"})
	if _, matched := state.MatchURLRuleWithContext(rGoodCookie, ip, now, nil); matched {
		t.Fatal("valid session cookie should not match")
	}
}

func TestAdvancedRulesEdgeRateLimiterAndExpiry(t *testing.T) {
	baseNow := int64(1700000000)
	rl := newEdgeRateLimiter()
	rl.maxEntries = 3

	state := BuildMatcherState(SyncPayload{
		ETag: "v1-rl",
		URLRules: []URLRulePayload{
			{
				ID:                 "rule_rl_login",
				Target:             "path",
				MatchType:          "prefix",
				Patterns:           []string{"/login"},
				Action:             "block",
				BlockStatus:        429,
				RateLimitRequests:  2,
				RateLimitWindowSec: 60,
			},
			{
				ID:        "rule_expired",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/temp-block"},
				Action:    "block",
				ExpiresAt: baseNow - 1,
			},
			{
				ID:        "rule_active_ttl",
				Target:    "path",
				MatchType: "prefix",
				Patterns:  []string{"/future-block"},
				Action:    "block",
				ExpiresAt: baseNow + 3600,
			},
		},
	})

	ip1 := netip.MustParseAddr("198.51.100.10")
	ip2 := netip.MustParseAddr("198.51.100.11")
	rLogin := httptest.NewRequest(http.MethodPost, "https://example.com/login", nil)

	// First 2 requests within window allowed; 3rd exceeds limit and triggers rule
	if _, matched := state.MatchURLRuleWithContext(rLogin, ip1, baseNow, rl); matched {
		t.Fatal("request 1 of 2 should not trigger rate limit")
	}
	if _, matched := state.MatchURLRuleWithContext(rLogin, ip1, baseNow+10, rl); matched {
		t.Fatal("request 2 of 2 should not trigger rate limit")
	}
	if rule, matched := state.MatchURLRuleWithContext(rLogin, ip1, baseNow+20, rl); !matched || rule.ID != "rule_rl_login" || rule.BlockStatus != 429 {
		t.Fatalf("request 3 of 2 should trigger rate limit rule with 429, got matched=%v rule=%+v", matched, rule)
	}
	// Separate IP has independent bucket
	if _, matched := state.MatchURLRuleWithContext(rLogin, ip2, baseNow+20, rl); matched {
		t.Fatal("different IP should have independent rate limit counter")
	}
	// After window expires, counter resets
	if _, matched := state.MatchURLRuleWithContext(rLogin, ip1, baseNow+61, rl); matched {
		t.Fatal("after rate-limit window resets, request 1 should pass")
	}

	// Expiry checks
	rExp := httptest.NewRequest(http.MethodGet, "https://example.com/temp-block", nil)
	if _, matched := state.MatchURLRuleWithContext(rExp, ip1, baseNow, rl); matched {
		t.Fatal("expired rule must be skipped")
	}
	rFut := httptest.NewRequest(http.MethodGet, "https://example.com/future-block", nil)
	if rule, matched := state.MatchURLRuleWithContext(rFut, ip1, baseNow, rl); !matched || rule.ID != "rule_active_ttl" {
		t.Fatalf("non-expired temporary rule should match, got matched=%v rule=%q", matched, rule.ID)
	}
}
