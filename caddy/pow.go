package fairway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	powCookieName            = "_fairway_pow"
	powVerifyPath            = "/.well-known/fairway/pow/verify"
	powTokenVersion          = "v1"
	powTokenVersionV2        = "v2"
	powModeAuto              = "auto"
	powModeInteractive       = "interactive"
	minInteractiveElapsedMs  = 50
	maxInteractiveElapsedMs  = 3600000
	minPowDifficulty         = 1
	maxPowDifficulty         = 8
	defaultPowDifficulty     = 4
	defaultPowCookieTTLSec   = 86400
	defaultPowChallengeTTL   = 300
	powClockSkewSec          = 30
	maxPowVerifyBodyBytes    = 4096
	maxPowChallengeLen       = 512
	maxPowNonceLen           = 64
	maxPowReplayEntries       = 200000
	powReplayPruneAt          = 16384
	powReplayPruneInterval    = 5
	powReplayShards           = 64
	powVerifyRateLimitMax     = 15
	powVerifyRateLimitV648Max = 60
	powVerifyRateLimitWindow  = 60
	defaultPowPageTitle      = "Verifying your browser"
	defaultPowPageSubtitle   = "Please wait while we verify your browser."
)

var defaultPowExemptPaths = []string{
	"/robots.txt",
	"/favicon.ico",
	"/.well-known/",
	"/healthz",
}

// PowPolicyPayload mirrors a single policy entry in SyncPayload.Pow.Policies.
type PowPolicyPayload struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Difficulty       int      `json:"difficulty"`
	Mode             string   `json:"mode,omitempty"`
	IncludeHosts     []string `json:"include_hosts"`
	ExcludeHosts     []string `json:"exclude_hosts"`
	ExemptPaths      []string `json:"exempt_paths"`
	ExemptUserAgents []string `json:"exempt_user_agents"`
	ExemptStatic     bool     `json:"exempt_static_assets"`
	DryRun           bool     `json:"dry_run"`
}

// PowConfigPayload mirrors the JSON `pow` object returned by GET /api/v1/sync.
type PowConfigPayload struct {
	Secret            string             `json:"secret"`
	DefaultDifficulty int                `json:"default_difficulty"`
	DefaultMode       string             `json:"default_mode,omitempty"`
	CookieTTLSec      int                `json:"cookie_ttl_sec"`
	ChallengeTTLSec   int                `json:"challenge_ttl_sec"`
	PageTitle         string             `json:"page_title"`
	PageSubtitle      string             `json:"page_subtitle"`
	Policies          []PowPolicyPayload `json:"policies"`
}

// CompiledPowPolicy is an immutable, pre-compiled Compute Challenge policy.
type CompiledPowPolicy struct {
	ID               string
	Name             string
	Difficulty       int
	Interactive      bool
	IncludeHosts     hostMatcher
	ExcludeHosts     hostMatcher
	ExemptPaths      []string
	ExemptUserAgents []string
	ExemptStatic     bool
	DryRun           bool
}

// CompiledPowConfig holds immutable fleet PoW settings and compiled policies.
type CompiledPowConfig struct {
	Secret             []byte
	DefaultDifficulty  int
	DefaultInteractive bool
	CookieTTLSec       int
	ChallengeTTLSec    int
	PageTitle          string
	PageSubtitle       string
	Policies           []CompiledPowPolicy
}

func normalizePowMode(raw, fallback string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case powModeInteractive:
		return powModeInteractive
	case powModeAuto:
		return powModeAuto
	default:
		if strings.EqualFold(strings.TrimSpace(fallback), powModeInteractive) {
			return powModeInteractive
		}
		return powModeAuto
	}
}

func clampPowDifficulty(d, fallback int) int {
	if fallback < minPowDifficulty || fallback > maxPowDifficulty {
		fallback = defaultPowDifficulty
	}
	if d < minPowDifficulty || d > maxPowDifficulty {
		return fallback
	}
	return d
}

func compilePowConfig(p *PowConfigPayload) CompiledPowConfig {
	cfg := CompiledPowConfig{
		DefaultDifficulty: defaultPowDifficulty,
		CookieTTLSec:      defaultPowCookieTTLSec,
		ChallengeTTLSec:   defaultPowChallengeTTL,
		PageTitle:         defaultPowPageTitle,
		PageSubtitle:      defaultPowPageSubtitle,
	}
	if p == nil {
		return cfg
	}

	if raw := strings.TrimSpace(p.Secret); raw != "" {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) >= 16 {
			cfg.Secret = decoded
		} else {
			sum := sha256.Sum256([]byte(raw))
			cfg.Secret = sum[:]
		}
	}
	cfg.DefaultDifficulty = clampPowDifficulty(p.DefaultDifficulty, defaultPowDifficulty)
	cfg.DefaultInteractive = normalizePowMode(p.DefaultMode, powModeAuto) == powModeInteractive
	if p.CookieTTLSec >= 60 && p.CookieTTLSec <= 30*86400 {
		cfg.CookieTTLSec = p.CookieTTLSec
	}
	if p.ChallengeTTLSec >= 30 && p.ChallengeTTLSec <= 3600 {
		cfg.ChallengeTTLSec = p.ChallengeTTLSec
	}
	if t := strings.TrimSpace(p.PageTitle); t != "" {
		cfg.PageTitle = t
	}
	if s := strings.TrimSpace(p.PageSubtitle); s != "" {
		cfg.PageSubtitle = s
	}

	policies := make([]CompiledPowPolicy, 0, len(p.Policies))
	for _, pol := range p.Policies {
		exemptPaths := make([]string, 0, len(pol.ExemptPaths))
		for _, ep := range pol.ExemptPaths {
			clean := strings.ToLower(strings.TrimSpace(ep))
			if clean != "" {
				exemptPaths = append(exemptPaths, clean)
			}
		}
		exemptUAs := make([]string, 0, len(pol.ExemptUserAgents))
		for _, eua := range pol.ExemptUserAgents {
			clean := strings.ToLower(strings.TrimSpace(eua))
			if clean != "" {
				exemptUAs = append(exemptUAs, clean)
			}
		}
		policies = append(policies, CompiledPowPolicy{
			ID:               pol.ID,
			Name:             pol.Name,
			Difficulty:       clampPowDifficulty(pol.Difficulty, cfg.DefaultDifficulty),
			Interactive:      normalizePowMode(pol.Mode, powModeAuto) == powModeInteractive,
			IncludeHosts:     compileHostMatcher(pol.IncludeHosts),
			ExcludeHosts:     compileHostMatcher(pol.ExcludeHosts),
			ExemptPaths:      exemptPaths,
			ExemptUserAgents: exemptUAs,
			ExemptStatic:     pol.ExemptStatic,
			DryRun:           pol.DryRun,
		})
	}
	cfg.Policies = policies
	return cfg
}

// clientSubnetKey maps IPv4 addresses to /24 and IPv6 addresses to /64 prefixes.
func clientSubnetKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	u := ip.Unmap().WithZone("")
	if u.Is4() {
		return netip.PrefixFrom(u, 24).Masked().String()
	}
	return netip.PrefixFrom(u, 64).Masked().String()
}

// computePowBindHash binds PoW tokens/cookies to Host + User-Agent + IP subnet (/24 or /64).
func computePowBindHash(secret []byte, host, ua string, clientIP netip.Addr) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("bind\x00"))
	_, _ = mac.Write([]byte(host))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(ua))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(clientSubnetKey(clientIP)))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func signPowPayload(secret []byte, domain, body string) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(body))
	return hex.EncodeToString(mac.Sum(nil))
}

func issuePowChallenge(secret []byte, difficulty, ttlSec int, host, ua string, clientIP netip.Addr, nowUnix int64) string {
	return issuePowChallengeWithMode(secret, difficulty, ttlSec, host, ua, clientIP, nowUnix, false)
}

func issuePowChallengeWithMode(secret []byte, difficulty, ttlSec int, host, ua string, clientIP netip.Addr, nowUnix int64, interactive bool) string {
	diff := clampPowDifficulty(difficulty, defaultPowDifficulty)
	if ttlSec < 30 {
		ttlSec = defaultPowChallengeTTL
	}
	var nonceBytes [16]byte
	_, _ = rand.Read(nonceBytes[:])
	nonceHex := hex.EncodeToString(nonceBytes[:])
	bindHash := computePowBindHash(secret, host, ua, clientIP)
	exp := nowUnix + int64(ttlSec)
	var body string
	if interactive {
		body = fmt.Sprintf("%s.%d.%d.%d.1.%s.%s", powTokenVersionV2, nowUnix, exp, diff, nonceHex, bindHash)
	} else {
		body = fmt.Sprintf("%s.%d.%d.%d.%s.%s", powTokenVersion, nowUnix, exp, diff, nonceHex, bindHash)
	}
	sig := signPowPayload(secret, "chal", body)
	return body + "." + sig
}

func issuePowPassCookieValue(secret []byte, difficulty, ttlSec int, host, ua string, clientIP netip.Addr, nowUnix int64) string {
	return issuePowPassCookieValueWithMode(secret, difficulty, ttlSec, host, ua, clientIP, nowUnix, false)
}

func issuePowPassCookieValueWithMode(secret []byte, difficulty, ttlSec int, host, ua string, clientIP netip.Addr, nowUnix int64, interactive bool) string {
	diff := clampPowDifficulty(difficulty, defaultPowDifficulty)
	if ttlSec < 60 {
		ttlSec = defaultPowCookieTTLSec
	}
	bindHash := computePowBindHash(secret, host, ua, clientIP)
	exp := nowUnix + int64(ttlSec)
	var body string
	if interactive {
		body = fmt.Sprintf("%s.%d.%d.%d.1.%s", powTokenVersionV2, nowUnix, exp, diff, bindHash)
	} else {
		body = fmt.Sprintf("%s.%d.%d.%d.%s", powTokenVersion, nowUnix, exp, diff, bindHash)
	}
	sig := signPowPayload(secret, "pass", body)
	return body + "." + sig
}

func verifyPowCookie(r *http.Request, secret []byte, host, ua string, clientIP netip.Addr, requiredDifficulty int, nowUnix int64) bool {
	return verifyPowCookieWithMode(r, secret, host, ua, clientIP, requiredDifficulty, false, nowUnix)
}

func verifyPowCookieWithMode(r *http.Request, secret []byte, host, ua string, clientIP netip.Addr, requiredDifficulty int, requireInteractive bool, nowUnix int64) bool {
	if r == nil || len(secret) == 0 {
		return false
	}
	for _, c := range r.CookiesNamed(powCookieName) {
		if c == nil || c.Value == "" {
			continue
		}
		if verifyPowCookieValueWithMode(c.Value, secret, host, ua, clientIP, requiredDifficulty, requireInteractive, nowUnix) {
			return true
		}
	}
	return false
}

func verifyPowCookieValue(val string, secret []byte, host, ua string, clientIP netip.Addr, requiredDifficulty int, nowUnix int64) bool {
	return verifyPowCookieValueWithMode(val, secret, host, ua, clientIP, requiredDifficulty, false, nowUnix)
}

func verifyPowCookieValueWithMode(val string, secret []byte, host, ua string, clientIP netip.Addr, requiredDifficulty int, requireInteractive bool, nowUnix int64) bool {
	if len(secret) == 0 || val == "" || len(val) > maxPowChallengeLen {
		return false
	}
	parts := strings.Split(val, ".")
	var (
		interactive bool
		bindPart    string
		sigPart     string
		body        string
	)
	switch {
	case len(parts) == 6 && parts[0] == powTokenVersion:
		interactive = false
		bindPart = parts[4]
		sigPart = parts[5]
		body = strings.Join(parts[:5], ".")
	case len(parts) == 7 && parts[0] == powTokenVersionV2:
		if parts[4] != "0" && parts[4] != "1" {
			return false
		}
		interactive = parts[4] == "1"
		bindPart = parts[5]
		sigPart = parts[6]
		body = strings.Join(parts[:6], ".")
	default:
		return false
	}
	iat, err1 := strconv.ParseInt(parts[1], 10, 64)
	exp, err2 := strconv.ParseInt(parts[2], 10, 64)
	diff, err3 := strconv.Atoi(parts[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if diff < minPowDifficulty || diff > maxPowDifficulty {
		return false
	}
	if diff < requiredDifficulty {
		return false
	}
	if requireInteractive && !interactive {
		return false
	}
	if nowUnix < iat-powClockSkewSec || nowUnix > exp {
		return false
	}
	expectedSig := signPowPayload(secret, "pass", body)
	if !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
		return false
	}
	expectedBind := computePowBindHash(secret, host, ua, clientIP)
	return hmac.Equal([]byte(bindPart), []byte(expectedBind))
}

type parsedPowChallenge struct {
	iat         int64
	exp         int64
	difficulty  int
	interactive bool
	nonceHex    string
	bindHash    string
}

func parseAndVerifyPowChallenge(challenge string, secret []byte, host, ua string, clientIP netip.Addr, nowUnix int64) (parsedPowChallenge, error) {
	if len(secret) == 0 {
		return parsedPowChallenge{}, errors.New("pow secret unavailable")
	}
	if challenge == "" || len(challenge) > maxPowChallengeLen {
		return parsedPowChallenge{}, errors.New("invalid challenge length")
	}
	parts := strings.Split(challenge, ".")
	var (
		interactive bool
		noncePart   string
		bindPart    string
		sigPart     string
		body        string
	)
	switch {
	case len(parts) == 7 && parts[0] == powTokenVersion:
		interactive = false
		noncePart = parts[4]
		bindPart = parts[5]
		sigPart = parts[6]
		body = strings.Join(parts[:6], ".")
	case len(parts) == 8 && parts[0] == powTokenVersionV2:
		if parts[4] != "0" && parts[4] != "1" {
			return parsedPowChallenge{}, errors.New("invalid challenge mode")
		}
		interactive = parts[4] == "1"
		noncePart = parts[5]
		bindPart = parts[6]
		sigPart = parts[7]
		body = strings.Join(parts[:7], ".")
	default:
		return parsedPowChallenge{}, errors.New("malformed challenge token")
	}
	iat, err1 := strconv.ParseInt(parts[1], 10, 64)
	exp, err2 := strconv.ParseInt(parts[2], 10, 64)
	diff, err3 := strconv.Atoi(parts[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return parsedPowChallenge{}, errors.New("invalid challenge fields")
	}
	if diff < minPowDifficulty || diff > maxPowDifficulty {
		return parsedPowChallenge{}, errors.New("invalid challenge difficulty")
	}
	if len(noncePart) != 32 || len(bindPart) != 32 || len(sigPart) != 64 {
		return parsedPowChallenge{}, errors.New("invalid challenge encoding")
	}
	expectedSig := signPowPayload(secret, "chal", body)
	if !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
		return parsedPowChallenge{}, errors.New("invalid challenge signature")
	}
	if nowUnix < iat-powClockSkewSec || nowUnix > exp {
		return parsedPowChallenge{}, errors.New("challenge expired")
	}
	expectedBind := computePowBindHash(secret, host, ua, clientIP)
	if !hmac.Equal([]byte(bindPart), []byte(expectedBind)) {
		return parsedPowChallenge{}, errors.New("challenge client binding mismatch")
	}
	return parsedPowChallenge{
		iat:         iat,
		exp:         exp,
		difficulty:  diff,
		interactive: interactive,
		nonceHex:    noncePart,
		bindHash:    bindPart,
	}, nil
}

func isPrintableASCIINonce(s string) bool {
	if len(s) == 0 || len(s) > maxPowNonceLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// hasLeadingHexZeros checks whether the first `difficulty` hex nibbles of sum are zero.
func hasLeadingHexZeros(sum [32]byte, difficulty int) bool {
	if difficulty <= 0 {
		return true
	}
	if difficulty > maxPowDifficulty {
		return false
	}
	fullBytes := difficulty / 2
	for i := 0; i < fullBytes; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	if difficulty%2 == 1 {
		if sum[fullBytes]&0xF0 != 0 {
			return false
		}
	}
	return true
}

type powInteractionMeta struct {
	Trusted     bool   `json:"trusted"`
	Visible     bool   `json:"visible"`
	Interaction string `json:"interaction"`
	ElapsedMs   int64  `json:"elapsed_ms"`
}

func validatePowInteractionMeta(meta *powInteractionMeta) error {
	return validatePowInteractionMetaWithServerTime(meta, 0, 0)
}

func validatePowInteractionMetaWithServerTime(meta *powInteractionMeta, iatUnix, nowUnix int64) error {
	if meta == nil {
		return errors.New("interactive verification required")
	}
	if !meta.Trusted {
		return errors.New("untrusted interaction")
	}
	if !meta.Visible {
		return errors.New("page not visible during interaction")
	}
	switch strings.ToLower(strings.TrimSpace(meta.Interaction)) {
	case "pointer", "touch", "keyboard":
	default:
		return errors.New("invalid interaction type")
	}
	if meta.ElapsedMs < minInteractiveElapsedMs || meta.ElapsedMs > maxInteractiveElapsedMs {
		return errors.New("invalid interaction timing")
	}
	if iatUnix > 0 && nowUnix > 0 {
		serverElapsedSec := nowUnix - iatUnix
		if serverElapsedSec < 0 {
			serverElapsedSec = 0
		}
		// Allow whole-second iat quantization (+2s) without granting +30s of free spoofed elapsed time.
		maxPlausibleMs := (serverElapsedSec + 2) * 1000
		if meta.ElapsedMs > maxPlausibleMs {
			return errors.New("inconsistent interaction timing")
		}
	}
	return nil
}

func verifyPowSolution(challenge, nonce string, secret []byte, host, ua string, clientIP netip.Addr, nowUnix int64, replay *powReplayCache) (parsedPowChallenge, error) {
	return verifyPowSolutionWithMeta(challenge, nonce, secret, host, ua, clientIP, nowUnix, replay, nil)
}

func verifyPowSolutionWithMeta(challenge, nonce string, secret []byte, host, ua string, clientIP netip.Addr, nowUnix int64, replay *powReplayCache, meta *powInteractionMeta) (parsedPowChallenge, error) {
	if !isPrintableASCIINonce(nonce) {
		return parsedPowChallenge{}, errors.New("invalid nonce")
	}
	parsed, err := parseAndVerifyPowChallenge(challenge, secret, host, ua, clientIP, nowUnix)
	if err != nil {
		return parsedPowChallenge{}, err
	}
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	if !hasLeadingHexZeros(sum, parsed.difficulty) {
		return parsedPowChallenge{}, errors.New("insufficient proof of work")
	}
	if parsed.interactive {
		if err := validatePowInteractionMetaWithServerTime(meta, parsed.iat, nowUnix); err != nil {
			return parsedPowChallenge{}, err
		}
	}
	if replay != nil && !replay.Consume(parsed.nonceHex, parsed.exp, nowUnix) {
		return parsedPowChallenge{}, errors.New("challenge already redeemed")
	}
	return parsed, nil
}

// sanitizeRedirectTarget guarantees same-origin relative redirects (blocks open redirects & CRLF).
func sanitizeRedirectTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") {
		return "/"
	}
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return "/"
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" {
		return "/"
	}
	return s
}

func isHTTPSRequest(r *http.Request, state *MatcherState) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if state == nil {
		return false
	}
	peerIP, ok := parseIPFromHostPort(r.RemoteAddr)
	if !ok {
		return false
	}
	if state.IsTrustedProxy(peerIP) || state.IsCloudflareProxy(peerIP) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

type powReplayShard struct {
	mu        sync.Mutex
	entries   map[string]int64
	lastPrune int64
	hasPruned bool
}

// powReplayCache is a sharded, bounded single-use nonce cache preventing replay of solved challenges.
// When a shard is full of unexpired nonces it fails closed rather than evicting live nonces.
type powReplayCache struct {
	maxEntries int
	pruneAt    int
	count      atomic.Int32
	shards     [powReplayShards]powReplayShard
}

func newPowReplayCache() *powReplayCache {
	c := &powReplayCache{
		maxEntries: maxPowReplayEntries,
		pruneAt:    powReplayPruneAt,
	}
	for i := range c.shards {
		c.shards[i].entries = make(map[string]int64)
	}
	return c
}

func (c *powReplayCache) shardParams(nonceHex string) (int, int, int) {
	capLimit := c.maxEntries
	if capLimit <= 0 {
		capLimit = maxPowReplayEntries
	}
	pruneAt := c.pruneAt
	if pruneAt <= 0 {
		pruneAt = powReplayPruneAt
	}
	if capLimit < powReplayShards {
		return 0, capLimit, pruneAt
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(nonceHex))
	idx := int(h.Sum32() % powReplayShards)
	perShardCap := (capLimit + powReplayShards - 1) / powReplayShards
	perShardPrune := max(1, (pruneAt+powReplayShards-1)/powReplayShards)
	return idx, perShardCap, perShardPrune
}

// Consume records nonceHex as spent until expUnix. Returns false if already spent or cache is saturated.
func (c *powReplayCache) Consume(nonceHex string, expUnix, nowUnix int64) bool {
	if c == nil || nonceHex == "" {
		return true
	}
	idx, shardCap, shardPruneAt := c.shardParams(nonceHex)
	s := &c.shards[idx]

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.entries == nil {
		s.entries = make(map[string]int64)
	}
	if prevExp, exists := s.entries[nonceHex]; exists && nowUnix <= prevExp {
		return false
	}
	if len(s.entries) >= shardCap || (len(s.entries) >= shardPruneAt && (!s.hasPruned || nowUnix-s.lastPrune >= powReplayPruneInterval)) {
		removed := 0
		for k, exp := range s.entries {
			if nowUnix > exp {
				delete(s.entries, k)
				removed++
			}
		}
		s.lastPrune = nowUnix
		s.hasPruned = true
		if removed > 0 {
			c.count.Add(-int32(removed))
		}
	}
	if len(s.entries) >= shardCap {
		// Fail closed: never evict an unexpired nonce to prevent challenge replay.
		return false
	}
	if _, existed := s.entries[nonceHex]; !existed {
		c.count.Add(1)
	}
	s.entries[nonceHex] = expUnix
	return true
}

func (a *App) activePowConfig(state *MatcherState) (CompiledPowConfig, []byte) {
	var cfg CompiledPowConfig
	if state != nil {
		cfg = state.pow
	} else {
		cfg = compilePowConfig(nil)
	}
	if len(cfg.Secret) > 0 {
		return cfg, cfg.Secret
	}
	return cfg, a.ephemeralPowSecret
}

type powVerifyPayload struct {
	Challenge string              `json:"challenge"`
	Nonce     string              `json:"nonce"`
	Redir     string              `json:"redir"`
	Meta      *powInteractionMeta `json:"meta,omitempty"`
}

func (a *App) handlePowVerify(w http.ResponseWriter, r *http.Request, state *MatcherState, clientIP netip.Addr, clientIPStr, host, ua string, nowUnix int64) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	if a.rateLimiter != nil && clientIP.IsValid() {
		u := clientIP.Unmap().WithZone("")
		v648Exceeded := false
		if u.Is6() {
			ip48 := netip.PrefixFrom(u, 48).Masked().Addr()
			v648Exceeded = a.rateLimiter.Exceeds("__pow_verify_v6_48__", ip48, powVerifyRateLimitV648Max, powVerifyRateLimitWindow, nowUnix)
		}
		if v648Exceeded || a.rateLimiter.Exceeds("__pow_verify__", u, powVerifyRateLimitMax, powVerifyRateLimitWindow, nowUnix) {
			w.Header().Set("Retry-After", strconv.Itoa(powVerifyRateLimitWindow))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "too_many_requests"})
			return
		}
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxPowVerifyBodyBytes+1))
	if err != nil || len(rawBody) > maxPowVerifyBodyBytes {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid_request"})
		return
	}

	var payload powVerifyPayload
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid_json"})
			return
		}
	} else {
		vals, err := url.ParseQuery(string(rawBody))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid_form"})
			return
		}
		payload.Challenge = vals.Get("challenge")
		payload.Nonce = vals.Get("nonce")
		payload.Redir = vals.Get("redir")
		if vals.Has("trusted") || vals.Has("interaction") {
			elapsedMs, _ := strconv.ParseInt(vals.Get("elapsed_ms"), 10, 64)
			payload.Meta = &powInteractionMeta{
				Trusted:     vals.Get("trusted") == "true" || vals.Get("trusted") == "1",
				Visible:     vals.Get("visible") == "true" || vals.Get("visible") == "1",
				Interaction: vals.Get("interaction"),
				ElapsedMs:   elapsedMs,
			}
		}
	}

	powCfg, secret := a.activePowConfig(state)
	parsed, err := verifyPowSolutionWithMeta(payload.Challenge, payload.Nonce, secret, host, ua, clientIP, nowUnix, a.powReplay, payload.Meta)
	if err != nil {
		refID := newRefID()
		w.Header().Set("X-Fairway-Ref", refID)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    false,
			"error": err.Error(),
			"ref":   refID,
		})
		a.enqueueEvent(AccessEvent{
			Ts:        nowUnix,
			IP:        clientIPStr,
			Host:      host,
			Method:    r.Method,
			Path:      powVerifyPath,
			Query:     "",
			Status:    http.StatusForbidden,
			LatencyMs: 0,
			UA:        ua,
			RuleID:    "pow_verify",
			Action:    "challenge_failed",
			RefID:     refID,
		})
		return
	}

	cookieVal := issuePowPassCookieValueWithMode(secret, parsed.difficulty, powCfg.CookieTTLSec, host, ua, clientIP, nowUnix, parsed.interactive)
	http.SetCookie(w, &http.Cookie{
		Name:     powCookieName,
		Value:    cookieVal,
		Path:     "/",
		MaxAge:   powCfg.CookieTTLSec,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r, state),
		SameSite: http.SameSiteLaxMode,
	})

	safeRedir := sanitizeRedirectTarget(payload.Redir)
	a.enqueueEvent(AccessEvent{
		Ts:        nowUnix,
		IP:        clientIPStr,
		Host:      host,
		Method:    r.Method,
		Path:      powVerifyPath,
		Query:     "",
		Status:    http.StatusOK,
		LatencyMs: 0,
		UA:        ua,
		RuleID:    "pow_verify",
		Action:    "challenge_passed",
		RefID:     "",
	})

	if strings.Contains(ct, "application/json") || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":       true,
			"redirect": safeRedir,
		})
		return
	}
	http.Redirect(w, r, safeRedir, http.StatusSeeOther)
}
