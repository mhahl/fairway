package fairway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func solveTestPow(challenge string, difficulty int) string {
	for n := 0; ; n++ {
		ns := strconv.Itoa(n)
		sum := sha256.Sum256([]byte(challenge + ":" + ns))
		if hasLeadingHexZeros(sum, difficulty) {
			return ns
		}
	}
}

func TestPowCryptoBindingAndDifficultyUpgrade(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := int64(1750000000)
	ipA := netip.MustParseAddr("203.0.113.10")
	ipSame24 := netip.MustParseAddr("203.0.113.250")
	ipDiff24 := netip.MustParseAddr("203.0.114.10")
	ipV6A := netip.MustParseAddr("2001:db8:abcd:12::1")
	ipV6Same64 := netip.MustParseAddr("2001:db8:abcd:12::ffff")
	ipV6Diff64 := netip.MustParseAddr("2001:db8:abcd:13::1")

	chal := issuePowChallenge(secret, 3, 300, "app.example.com", "Mozilla/5.0", ipA, now)
	nonce := solveTestPow(chal, 3)

	// 1. Valid solution from same /24 subnet succeeds
	replay := newPowReplayCache()
	parsed, err := verifyPowSolution(chal, nonce, secret, "app.example.com", "Mozilla/5.0", ipSame24, now+10, replay)
	if err != nil {
		t.Fatalf("expected valid solution within same /24, got err: %v", err)
	}
	if parsed.difficulty != 3 {
		t.Fatalf("got difficulty %d, want 3", parsed.difficulty)
	}

	// 2. Single-use replay cache rejects re-submitting same challenge
	if _, err := verifyPowSolution(chal, nonce, secret, "app.example.com", "Mozilla/5.0", ipSame24, now+12, replay); err == nil {
		t.Fatalf("expected replay rejection on second redemption")
	}

	// 3. Binding mismatch rejects (different /24, host, UA)
	chal2 := issuePowChallenge(secret, 2, 300, "app.example.com", "Mozilla/5.0", ipA, now)
	nonce2 := solveTestPow(chal2, 2)
	if _, err := verifyPowSolution(chal2, nonce2, secret, "app.example.com", "Mozilla/5.0", ipDiff24, now+1, nil); err == nil {
		t.Fatalf("expected rejection for different /24 subnet")
	}
	if _, err := verifyPowSolution(chal2, nonce2, secret, "other.example.com", "Mozilla/5.0", ipA, now+1, nil); err == nil {
		t.Fatalf("expected rejection for different host")
	}
	if _, err := verifyPowSolution(chal2, nonce2, secret, "app.example.com", "curl/8.0", ipA, now+1, nil); err == nil {
		t.Fatalf("expected rejection for different UA")
	}

	// 4. Expired challenge rejected
	if _, err := verifyPowSolution(chal2, nonce2, secret, "app.example.com", "Mozilla/5.0", ipA, now+301, nil); err == nil {
		t.Fatalf("expected rejection for expired challenge")
	}

	// 5. Pass cookie verification: same /24 passes, different /24 fails, difficulty upgrade fails
	cookieVal := issuePowPassCookieValue(secret, 3, 86400, "app.example.com", "Mozilla/5.0", ipA, now)
	if !verifyPowCookieValue(cookieVal, secret, "app.example.com", "Mozilla/5.0", ipSame24, 3, now+100) {
		t.Fatalf("expected cookie valid within same /24")
	}
	if verifyPowCookieValue(cookieVal, secret, "app.example.com", "Mozilla/5.0", ipDiff24, 3, now+100) {
		t.Fatalf("expected cookie invalid for different /24")
	}
	if verifyPowCookieValue(cookieVal, secret, "app.example.com", "Mozilla/5.0", ipA, 4, now+100) {
		t.Fatalf("expected D3 cookie rejected when D4 required")
	}
	if verifyPowCookieValue(cookieVal, secret, "app.example.com", "Mozilla/5.0", ipA, 3, now+86401) {
		t.Fatalf("expected expired cookie rejected")
	}

	// 6. IPv6 /64 binding
	v6Cookie := issuePowPassCookieValue(secret, 4, 86400, "app.example.com", "Mozilla/5.0", ipV6A, now)
	if !verifyPowCookieValue(v6Cookie, secret, "app.example.com", "Mozilla/5.0", ipV6Same64, 4, now+5) {
		t.Fatalf("expected IPv6 cookie valid within same /64")
	}
	if verifyPowCookieValue(v6Cookie, secret, "app.example.com", "Mozilla/5.0", ipV6Diff64, 4, now+5) {
		t.Fatalf("expected IPv6 cookie invalid for different /64")
	}
}

func TestSanitizeRedirectTarget(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/dashboard?tab=1", "/dashboard?tab=1"},
		{"/", "/"},
		{"", "/"},
		{"//evil.com/phish", "/"},
		{"/\\evil.com", "/"},
		{"https://evil.com/path", "/"},
		{"javascript:alert(1)", "/"},
		{"/ok\r\nSet-Cookie: bad=1", "/"},
	}
	for _, tc := range cases {
		if got := sanitizeRedirectTarget(tc.in); got != tc.want {
			t.Errorf("sanitizeRedirectTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMatchPowPolicySpecificityAndTraversalSafety(t *testing.T) {
	state := BuildMatcherState(SyncPayload{
		ETag: "v1-spec",
		Pow: &PowConfigPayload{
			Secret:            hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)),
			DefaultDifficulty: 4,
			Policies: []PowPolicyPayload{
				{
					ID:           "pol_catchall",
					Name:         "Catch-all",
					Difficulty:   4,
					IncludeHosts: []string{},
					ExemptPaths:  []string{"/healthz"},
					ExemptStatic: true,
				},
				{
					ID:           "pol_wildcard",
					Name:         "Wildcard",
					Difficulty:   4,
					IncludeHosts: []string{"*.example.com"},
					ExemptPaths:  []string{"/robots.txt"},
					ExemptStatic: true,
				},
				{
					ID:               "pol_exact",
					Name:             "Exact Git",
					Difficulty:       5,
					Mode:             "interactive",
					IncludeHosts:     []string{"git.example.com"},
					ExemptPaths:      []string{"/api/v1/"},
					ExemptUserAgents: []string{"UptimeKuma"},
					ExemptStatic:     true,
				},
			},
		},
	})

	// Exact host beats wildcard and catch-all, and owns its exemptions and interactive mode
	rExact := httptest.NewRequest(http.MethodGet, "https://git.example.com/repo", nil)
	matched, exempt, _, diff, interactive, id := state.MatchPowPolicy(rExact, "git.example.com")
	if !matched || exempt || diff != 5 || !interactive || id != "pol_exact" {
		t.Fatalf("exact match got (%v,%v,%d,%v,%s), want (true,false,5,true,pol_exact)", matched, exempt, diff, interactive, id)
	}

	// Exact host exemption works
	rExactExempt := httptest.NewRequest(http.MethodGet, "https://git.example.com/api/v1/repos", nil)
	matched, exempt, _, _, _, id = state.MatchPowPolicy(rExactExempt, "git.example.com")
	if !matched || !exempt || id != "pol_exact" {
		t.Fatalf("expected pol_exact to exempt /api/v1/, got matched=%v exempt=%v id=%s", matched, exempt, id)
	}

	// Path traversal cannot abuse /api/v1/ exemption to bypass PoW on /admin
	rTraversal := httptest.NewRequest(http.MethodGet, "https://git.example.com/api/v1/../../admin", nil)
	matched, exempt, _, _, _, _ = state.MatchPowPolicy(rTraversal, "git.example.com")
	if !matched || exempt {
		t.Fatalf("path traversal should NOT be exempted (matched=%v exempt=%v)", matched, exempt)
	}

	// UA exemption on exact host
	rUA := httptest.NewRequest(http.MethodGet, "https://git.example.com/repo", nil)
	rUA.Header.Set("User-Agent", "UptimeKuma/1.23")
	_, exempt, _, _, _, _ = state.MatchPowPolicy(rUA, "git.example.com")
	if !exempt {
		t.Fatalf("expected UptimeKuma UA to be exempt")
	}

	// Wildcard beats catch-all
	rWild := httptest.NewRequest(http.MethodGet, "https://blog.example.com/post", nil)
	matched, exempt, _, diff, interactive, id = state.MatchPowPolicy(rWild, "blog.example.com")
	if !matched || exempt || diff != 4 || interactive || id != "pol_wildcard" {
		t.Fatalf("wildcard match got (%v,%v,%d,%v,%s), want (true,false,4,false,pol_wildcard)", matched, exempt, diff, interactive, id)
	}

	// Catch-all catches other domains
	rOther := httptest.NewRequest(http.MethodGet, "https://other.org/page", nil)
	matched, exempt, _, _, interactive, id = state.MatchPowPolicy(rOther, "other.org")
	if !matched || exempt || interactive || id != "pol_catchall" {
		t.Fatalf("catchall match got (%v,%v,%v,%s), want (true,false,false,pol_catchall)", matched, exempt, interactive, id)
	}
}

func TestServeHTTPPowEndToEndAndPrecedence(t *testing.T) {
	secretHex := hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	app := &App{
		cfg:                Config{BlockMode: "html", BlockStatus: 403, LogStaticAssets: true},
		localBans:          newLocalBanCache(localInstantBanTTL),
		powReplay:          newPowReplayCache(),
		ephemeralPowSecret: bytes.Repeat([]byte{0x11}, 32),
		eventsCh:           make(chan AccessEvent, 64),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag:      "v1-pow",
		Allowlist: []string{"192.0.2.5/32"},
		Decisions: DecisionsPayload{
			IPs:          []string{"198.51.100.99"},
			ChallengeIPs: []string{"198.51.100.50"},
		},
		URLRules: []URLRulePayload{
			{
				ID:                  "rule_chal_search",
				Name:                "Challenge Search",
				Target:              "path",
				MatchType:           "prefix",
				Patterns:            []string{"/search"},
				Action:              "challenge",
				ChallengeDifficulty: 2,
			},
		},
		Pow: &PowConfigPayload{
			Secret:            secretHex,
			DefaultDifficulty: 2,
			CookieTTLSec:      3600,
			ChallengeTTLSec:   300,
			PageTitle:         "Checking browser",
			PageSubtitle:      "Protected test site",
			Policies: []PowPolicyPayload{
				{
					ID:           "pol_app",
					Name:         "App Shield",
					Difficulty:   2,
					IncludeHosts: []string{"shield.example.com"},
					ExemptPaths:  []string{"/robots.txt"},
					ExemptStatic: true,
				},
			},
		},
	}))

	m := &Middleware{app: app}
	upstreamCalled := 0
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		upstreamCalled++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("UPSTREAM_OK"))
		return nil
	})

	// 1. Strict non-HTML curl to shield host -> 429 JSON with ONLY error + ref (no challenge token)
	reqCurl := httptest.NewRequest(http.MethodGet, "https://shield.example.com/secret", nil)
	reqCurl.RemoteAddr = "203.0.113.10:1234"
	reqCurl.Header.Set("User-Agent", "curl/8.5")
	recCurl := httptest.NewRecorder()
	if err := m.ServeHTTP(recCurl, reqCurl, next); err != nil {
		t.Fatalf("ServeHTTP curl err: %v", err)
	}
	if recCurl.Code != http.StatusTooManyRequests {
		t.Fatalf("curl status = %d, want 429", recCurl.Code)
	}
	var denyBody map[string]any
	if err := json.Unmarshal(recCurl.Body.Bytes(), &denyBody); err != nil {
		t.Fatalf("invalid 429 JSON: %v", err)
	}
	if denyBody["error"] != "challenge_required" || denyBody["ref"] == "" {
		t.Fatalf("unexpected 429 JSON body: %v", denyBody)
	}
	if _, hasChal := denyBody["challenge"]; hasChal {
		t.Fatalf("429 JSON must NOT expose raw challenge token: %v", denyBody)
	}
	if upstreamCalled != 0 {
		t.Fatalf("upstream should not be called on 429")
	}

	// 2. Exempt path (/robots.txt) passes through
	reqRobots := httptest.NewRequest(http.MethodGet, "https://shield.example.com/robots.txt", nil)
	reqRobots.RemoteAddr = "203.0.113.10:1234"
	recRobots := httptest.NewRecorder()
	_ = m.ServeHTTP(recRobots, reqRobots, next)
	if recRobots.Code != http.StatusOK || recRobots.Body.String() != "UPSTREAM_OK" {
		t.Fatalf("exempt /robots.txt failed: %d %q", recRobots.Code, recRobots.Body.String())
	}

	// 3. ACME challenge always bypasses PoW
	reqACME := httptest.NewRequest(http.MethodGet, "https://shield.example.com/.well-known/acme-challenge/abc_123-XYZ", nil)
	reqACME.RemoteAddr = "203.0.113.10:1234"
	recACME := httptest.NewRecorder()
	_ = m.ServeHTTP(recACME, reqACME, next)
	if recACME.Body.String() != "UPSTREAM_OK" {
		t.Fatalf("ACME bypass failed")
	}

	// 4. Allowlisted IP bypasses PoW
	reqAllow := httptest.NewRequest(http.MethodGet, "https://shield.example.com/secret", nil)
	reqAllow.RemoteAddr = "192.0.2.5:1234"
	recAllow := httptest.NewRecorder()
	_ = m.ServeHTTP(recAllow, reqAllow, next)
	if recAllow.Body.String() != "UPSTREAM_OK" {
		t.Fatalf("allowlisted IP bypass failed")
	}

	// 5. Hard-banned IP is blocked even on /.well-known/fairway/pow/verify
	reqBannedVerify := httptest.NewRequest(http.MethodPost, "https://shield.example.com"+powVerifyPath, strings.NewReader(`{}`))
	reqBannedVerify.RemoteAddr = "198.51.100.99:9999"
	reqBannedVerify.Header.Set("Content-Type", "application/json")
	recBanned := httptest.NewRecorder()
	_ = m.ServeHTTP(recBanned, reqBannedVerify, next)
	if recBanned.Code != http.StatusForbidden {
		t.Fatalf("banned IP on verify got %d, want 403", recBanned.Code)
	}

	// 6. Browser HTML GET -> 429 interstitial -> solve -> POST verify -> cookie -> subsequent GET reaches upstream
	reqBrowser := httptest.NewRequest(http.MethodGet, "https://shield.example.com/dashboard?a=1", nil)
	reqBrowser.RemoteAddr = "203.0.113.20:5555"
	reqBrowser.Header.Set("Accept", "text/html,application/xhtml+xml")
	reqBrowser.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	recBrowser := httptest.NewRecorder()
	_ = m.ServeHTTP(recBrowser, reqBrowser, next)
	if recBrowser.Code != http.StatusTooManyRequests {
		t.Fatalf("HTML challenge status = %d, want 429", recBrowser.Code)
	}
	htmlBody := recBrowser.Body.String()
	if !strings.Contains(htmlBody, "<noscript>") || !strings.Contains(htmlBody, "Checking browser") {
		t.Fatalf("interstitial missing expected content")
	}
	cfgRe := regexp.MustCompile(`<script id="fairway-pow-cfg" type="application/json">([^<]+)</script>`)
	matches := cfgRe.FindStringSubmatch(htmlBody)
	if len(matches) != 2 {
		t.Fatalf("could not extract fairway-pow-cfg JSON from interstitial")
	}
	var clientCfg powClientConfig
	if err := json.Unmarshal([]byte(matches[1]), &clientCfg); err != nil {
		t.Fatalf("failed to parse client cfg JSON: %v", err)
	}
	nonce := solveTestPow(clientCfg.Challenge, clientCfg.Difficulty)

	verifyBodyBytes, _ := json.Marshal(powVerifyPayload{
		Challenge: clientCfg.Challenge,
		Nonce:     nonce,
		Redir:     clientCfg.Redir,
	})
	reqVerify := httptest.NewRequest(http.MethodPost, "https://shield.example.com"+powVerifyPath, bytes.NewReader(verifyBodyBytes))
	reqVerify.RemoteAddr = "203.0.113.21:5555" // different IP in same /24 subnet
	reqVerify.Header.Set("Content-Type", "application/json")
	reqVerify.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	recVerify := httptest.NewRecorder()
	_ = m.ServeHTTP(recVerify, reqVerify, next)
	if recVerify.Code != http.StatusOK {
		t.Fatalf("verify status = %d, want 200 (body=%s)", recVerify.Code, recVerify.Body.String())
	}
	cookies := recVerify.Result().Cookies()
	var powCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == powCookieName {
			powCookie = c
		}
	}
	if powCookie == nil || powCookie.Domain != "" || !powCookie.HttpOnly {
		t.Fatalf("expected host-only HttpOnly _fairway_pow cookie, got %+v", powCookie)
	}

	// Follow-up GET with cookie reaches upstream
	reqAfter := httptest.NewRequest(http.MethodGet, "https://shield.example.com/dashboard?a=1", nil)
	reqAfter.RemoteAddr = "203.0.113.22:5555"
	reqAfter.Header.Set("Accept", "text/html")
	reqAfter.Header.Set("User-Agent", "Mozilla/5.0 TestBrowser")
	reqAfter.AddCookie(powCookie)
	recAfter := httptest.NewRecorder()
	_ = m.ServeHTTP(recAfter, reqAfter, next)
	if recAfter.Code != http.StatusOK || recAfter.Body.String() != "UPSTREAM_OK" {
		t.Fatalf("follow-up request with valid cookie failed: %d %q", recAfter.Code, recAfter.Body.String())
	}

	// 7. IP Challenge Decision triggers on non-shield host
	reqChalIP := httptest.NewRequest(http.MethodGet, "https://unshielded.example.com/hello", nil)
	reqChalIP.RemoteAddr = "198.51.100.50:4444"
	recChalIP := httptest.NewRecorder()
	_ = m.ServeHTTP(recChalIP, reqChalIP, next)
	if recChalIP.Code != http.StatusTooManyRequests {
		t.Fatalf("challenged IP on non-shield host got %d, want 429", recChalIP.Code)
	}

	// 8. URL rule challenge triggers on non-shield host
	reqRuleChal := httptest.NewRequest(http.MethodGet, "https://unshielded.example.com/search?q=test", nil)
	reqRuleChal.RemoteAddr = "203.0.113.88:4444"
	recRuleChal := httptest.NewRecorder()
	_ = m.ServeHTTP(recRuleChal, reqRuleChal, next)
	if recRuleChal.Code != http.StatusTooManyRequests {
		t.Fatalf("URL rule challenge got %d, want 429", recRuleChal.Code)
	}

	if app.challengedDelta.Load() < 4 {
		t.Fatalf("expected challengedDelta >= 4, got %d", app.challengedDelta.Load())
	}
}

func TestCaddyfileChallengeDirectiveAndSyncHeader(t *testing.T) {
	var m Middleware
	d := caddyfile.NewTestDispenser(`
		fairway {
			challenge 5
			exempt_path /api/webhook /status
		}
	`)
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile failed: %v", err)
	}
	if !m.Challenge || m.ChallengeDifficulty != 5 || len(m.ExemptPaths) != 2 {
		t.Fatalf("unexpected middleware config: %+v", m)
	}

	// Shorthand `fairway challenge 3 interactive`
	var m2 Middleware
	d2 := caddyfile.NewTestDispenser(`fairway challenge 3 interactive`)
	if err := m2.UnmarshalCaddyfile(d2); err != nil {
		t.Fatalf("shorthand challenge parse failed: %v", err)
	}
	if !m2.Challenge || m2.ChallengeDifficulty != 3 || !m2.ChallengeInteractive {
		t.Fatalf("unexpected shorthand config: %+v", m2)
	}

	// Shorthand `fairway challenge interactive`
	var m3 Middleware
	d3 := caddyfile.NewTestDispenser(`fairway challenge interactive`)
	if err := m3.UnmarshalCaddyfile(d3); err != nil {
		t.Fatalf("interactive shorthand parse failed: %v", err)
	}
	if !m3.Challenge || m3.ChallengeDifficulty != 0 || !m3.ChallengeInteractive {
		t.Fatalf("unexpected interactive shorthand config: %+v", m3)
	}

	// Verify X-Fairway-Challenged-Delta is sent on sync and restored on error
	var gotChallengedHdr string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotChallengedHdr = r.Header.Get("X-Fairway-Challenged-Delta")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()

	app := &App{
		cfg:        Config{CentralURL: srv.URL, SyncInterval: time.Second},
		httpClient: srv.Client(),
	}
	app.setCredentials(&Credentials{NodeID: "nd_1", APIKey: "sk_test"})
	app.challengedDelta.Store(7)
	status, err := app.syncOnce(context.Background())
	if err != nil || status != http.StatusNotModified {
		t.Fatalf("syncOnce failed: status=%d err=%v", status, err)
	}
	if gotChallengedHdr != "7" {
		t.Fatalf("X-Fairway-Challenged-Delta = %q, want 7", gotChallengedHdr)
	}
	if app.challengedDelta.Load() != 0 {
		t.Fatalf("expected challengedDelta reset to 0 after successful sync")
	}
}

func TestPowInteractiveModeAndCookieStepUp(t *testing.T) {
	secretHex := hex.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	app := &App{
		cfg:                Config{BlockMode: "html", BlockStatus: 403, LogStaticAssets: true},
		localBans:          newLocalBanCache(localInstantBanTTL),
		powReplay:          newPowReplayCache(),
		ephemeralPowSecret: bytes.Repeat([]byte{0x22}, 32),
		eventsCh:           make(chan AccessEvent, 64),
	}
	app.state.Store(BuildMatcherState(SyncPayload{
		ETag: "v1-interactive",
		Pow: &PowConfigPayload{
			Secret:            secretHex,
			DefaultDifficulty: 2,
			DefaultMode:       "auto",
			CookieTTLSec:      3600,
			ChallengeTTLSec:   300,
			PageTitle:         "Human Check",
			PageSubtitle:      "Click to continue.",
			Policies: []PowPolicyPayload{
				{
					ID:           "pol_interactive",
					Name:         "Interactive App",
					Difficulty:   2,
					Mode:         "interactive",
					IncludeHosts: []string{"strict.example.com"},
					ExemptStatic: true,
				},
			},
		},
	}))

	m := &Middleware{app: app}
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("STRICT_OK"))
		return nil
	})

	// 1. An auto-solved v1 pass cookie MUST NOT bypass an interactive policy
	autoCookieVal := issuePowPassCookieValueWithMode(bytes.Repeat([]byte{0x77}, 32), 2, 3600, "strict.example.com", "Mozilla/5.0 Test", netip.MustParseAddr("203.0.113.30"), time.Now().Unix(), false)
	reqAutoCookie := httptest.NewRequest(http.MethodGet, "https://strict.example.com/private", nil)
	reqAutoCookie.RemoteAddr = "203.0.113.30:4000"
	reqAutoCookie.Header.Set("Accept", "text/html")
	reqAutoCookie.Header.Set("User-Agent", "Mozilla/5.0 Test")
	reqAutoCookie.AddCookie(&http.Cookie{Name: powCookieName, Value: autoCookieVal})
	recInter := httptest.NewRecorder()
	if err := m.ServeHTTP(recInter, reqAutoCookie, next); err != nil {
		t.Fatalf("ServeHTTP err: %v", err)
	}
	if recInter.Code != http.StatusTooManyRequests || strings.Contains(recInter.Body.String(), "STRICT_OK") {
		t.Fatalf("expected interactive interstitial step-up (429), got %d %q", recInter.Code, recInter.Body.String())
	}
	htmlBody := recInter.Body.String()
	if !strings.Contains(htmlBody, `id="fw-verify-btn"`) || !strings.Contains(htmlBody, `"interactive":true`) {
		t.Fatalf("interactive interstitial missing button or interactive config")
	}

	cfgRe := regexp.MustCompile(`<script id="fairway-pow-cfg" type="application/json">([^<]+)</script>`)
	matches := cfgRe.FindStringSubmatch(htmlBody)
	if len(matches) != 2 {
		t.Fatalf("could not extract fairway-pow-cfg JSON")
	}
	var clientCfg powClientConfig
	if err := json.Unmarshal([]byte(matches[1]), &clientCfg); err != nil {
		t.Fatalf("failed to parse client cfg JSON: %v", err)
	}
	if !clientCfg.Interactive {
		t.Fatalf("expected clientCfg.Interactive == true")
	}
	nonce := solveTestPow(clientCfg.Challenge, clientCfg.Difficulty)

	// 2. Submitting without interaction meta is rejected (403)
	badCases := []struct {
		name string
		meta *powInteractionMeta
	}{
		{"missing_meta", nil},
		{"untrusted", &powInteractionMeta{Trusted: false, Visible: true, Interaction: "pointer", ElapsedMs: 400}},
		{"hidden", &powInteractionMeta{Trusted: true, Visible: false, Interaction: "pointer", ElapsedMs: 400}},
		{"bad_kind", &powInteractionMeta{Trusted: true, Visible: true, Interaction: "script", ElapsedMs: 400}},
		{"too_fast", &powInteractionMeta{Trusted: true, Visible: true, Interaction: "pointer", ElapsedMs: 10}},
	}
	for _, tc := range badCases {
		bodyBytes, _ := json.Marshal(powVerifyPayload{
			Challenge: clientCfg.Challenge,
			Nonce:     nonce,
			Redir:     clientCfg.Redir,
			Meta:      tc.meta,
		})
		reqBad := httptest.NewRequest(http.MethodPost, "https://strict.example.com"+powVerifyPath, bytes.NewReader(bodyBytes))
		reqBad.RemoteAddr = "203.0.113.30:4000"
		reqBad.Header.Set("Content-Type", "application/json")
		reqBad.Header.Set("User-Agent", "Mozilla/5.0 Test")
		recBad := httptest.NewRecorder()
		_ = m.ServeHTTP(recBad, reqBad, next)
		if recBad.Code != http.StatusForbidden {
			t.Fatalf("%s: got status %d, want 403 (body=%s)", tc.name, recBad.Code, recBad.Body.String())
		}
	}

	// 3. Valid keyboard interaction meta succeeds and mints v2 interactive cookie
	okBody, _ := json.Marshal(powVerifyPayload{
		Challenge: clientCfg.Challenge,
		Nonce:     nonce,
		Redir:     clientCfg.Redir,
		Meta: &powInteractionMeta{
			Trusted:     true,
			Visible:     true,
			Interaction: "keyboard",
			ElapsedMs:   420,
		},
	})
	reqOK := httptest.NewRequest(http.MethodPost, "https://strict.example.com"+powVerifyPath, bytes.NewReader(okBody))
	reqOK.RemoteAddr = "203.0.113.30:4000"
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("User-Agent", "Mozilla/5.0 Test")
	recOK := httptest.NewRecorder()
	_ = m.ServeHTTP(recOK, reqOK, next)
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid interactive verify got %d, want 200 (body=%s)", recOK.Code, recOK.Body.String())
	}
	var passCookie *http.Cookie
	for _, c := range recOK.Result().Cookies() {
		if c.Name == powCookieName {
			passCookie = c
		}
	}
	if passCookie == nil || !strings.HasPrefix(passCookie.Value, "v2.") {
		t.Fatalf("expected v2 interactive pass cookie, got %+v", passCookie)
	}

	// 4. Follow-up request with v2 interactive cookie reaches upstream
	reqFollow := httptest.NewRequest(http.MethodGet, "https://strict.example.com/private", nil)
	reqFollow.RemoteAddr = "203.0.113.31:4000"
	reqFollow.Header.Set("Accept", "text/html")
	reqFollow.Header.Set("User-Agent", "Mozilla/5.0 Test")
	reqFollow.AddCookie(passCookie)
	recFollow := httptest.NewRecorder()
	_ = m.ServeHTTP(recFollow, reqFollow, next)
	if recFollow.Code != http.StatusOK || recFollow.Body.String() != "STRICT_OK" {
		t.Fatalf("follow-up with v2 interactive cookie failed: %d %q", recFollow.Code, recFollow.Body.String())
	}

	// 5. v2 interactive cookie also satisfies non-interactive (auto) cookie check
	if !verifyPowCookieValueWithMode(passCookie.Value, bytes.Repeat([]byte{0x77}, 32), "strict.example.com", "Mozilla/5.0 Test", netip.MustParseAddr("203.0.113.31"), 2, false, time.Now().Unix()) {
		t.Fatalf("expected v2 interactive cookie to also satisfy auto requirement")
	}
}
