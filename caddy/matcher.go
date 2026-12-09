package fairway

import (
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gaissmai/bart"
	"go.uber.org/zap"
)

// URLRulePayload mirrors the JSON url_rule object returned by GET /api/v1/sync.
type URLRulePayload struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Target              string   `json:"target"`
	HeaderName          string   `json:"header_name,omitempty"`
	MatchType           string   `json:"match_type"`
	Negate              bool     `json:"negate,omitempty"`
	Patterns            []string `json:"patterns"`
	Methods             []string `json:"methods,omitempty"`
	IncludeHosts        []string `json:"include_hosts,omitempty"`
	ExcludeHosts        []string `json:"exclude_hosts"`
	IncludePaths        []string `json:"include_paths,omitempty"`
	ExcludePaths        []string `json:"exclude_paths,omitempty"`
	IncludeCountries    []string `json:"include_countries,omitempty"`
	ExcludeCountries    []string `json:"exclude_countries,omitempty"`
	IncludeASNs         []string `json:"include_asns,omitempty"`
	ExcludeASNs         []string `json:"exclude_asns,omitempty"`
	IncludeCIDRs        []string `json:"include_cidrs,omitempty"`
	ExcludeCIDRs        []string `json:"exclude_cidrs,omitempty"`
	Action              string   `json:"action"`
	BlockStatus         int      `json:"block_status,omitempty"`
	ChallengeDifficulty int      `json:"challenge_difficulty,omitempty"`
	RateLimitRequests   int      `json:"rate_limit_requests,omitempty"`
	RateLimitWindowSec  int      `json:"rate_limit_window_sec,omitempty"`
	ExpiresAt           int64    `json:"expires_at,omitempty"`
	DryRun              bool     `json:"dry_run"`
}

// SyncPayload mirrors the JSON payload returned by GET /api/v1/sync.
type SyncPayload struct {
	ETag              string              `json:"etag"`
	TrustedProxies    []string            `json:"trusted_proxies"`
	CloudflareProxies []string            `json:"cloudflare_proxies"`
	Allowlist         []string            `json:"allowlist"`
	Decisions         DecisionsPayload    `json:"decisions"`
	URLRules          []URLRulePayload    `json:"url_rules"`
	GeoCIDRs          map[string][]string `json:"geo_cidrs,omitempty"`
	ASNCIDRs          map[string][]string `json:"asn_cidrs,omitempty"`
	Pow               *PowConfigPayload   `json:"pow,omitempty"`
}

type DecisionsPayload struct {
	IPs                   []string       `json:"ips"`
	CIDRs                 []string       `json:"cidrs"`
	ChallengeIPs          []string       `json:"challenge_ips,omitempty"`
	ChallengeCIDRs        []string       `json:"challenge_cidrs,omitempty"`
	ChallengeDifficulties map[string]int `json:"challenge_difficulties,omitempty"`
}

type cidrDifficultyEntry struct {
	prefix     netip.Prefix
	difficulty int
}

type hostMatcher struct {
	exact    map[string]struct{}
	suffixes []string // leading-dot suffixes from "*.example.com" -> ".example.com"
}

func compileHostMatcher(raw []string) hostMatcher {
	var hm hostMatcher
	for _, h := range raw {
		clean := normalizeHost(h)
		if clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "*.") && len(clean) > 2 {
			hm.suffixes = append(hm.suffixes, clean[1:])
			continue
		}
		if hm.exact == nil {
			hm.exact = make(map[string]struct{}, len(raw))
		}
		hm.exact[clean] = struct{}{}
	}
	return hm
}

func (hm hostMatcher) isEmpty() bool {
	return len(hm.exact) == 0 && len(hm.suffixes) == 0
}

func (hm hostMatcher) matches(host string) bool {
	return hm.matchSpecificity(host) > 0
}

// matchSpecificity returns 2 for exact host match, 1 for wildcard suffix match, or 0 for no match.
func (hm hostMatcher) matchSpecificity(host string) int {
	if host == "" {
		return 0
	}
	if _, ok := hm.exact[host]; ok {
		return 2
	}
	for _, sfx := range hm.suffixes {
		if len(host) > len(sfx) && strings.HasSuffix(host, sfx) {
			return 1
		}
	}
	return 0
}

type contentLengthCheck struct {
	op    string
	value int64
}

func parseContentLengthCheck(raw string) (contentLengthCheck, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return contentLengthCheck{}, false
	}
	op := ">="
	for _, pfx := range []string{">=", "<=", ">", "<", "="} {
		if strings.HasPrefix(s, pfx) {
			op = pfx
			s = strings.TrimSpace(s[len(pfx):])
			break
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return contentLengthCheck{}, false
	}
	return contentLengthCheck{op: op, value: v}, true
}

func evalContentLengthChecks(cl int64, checks []contentLengthCheck) bool {
	for _, c := range checks {
		switch c.op {
		case ">=":
			if cl >= c.value {
				return true
			}
		case "<=":
			if cl <= c.value {
				return true
			}
		case ">":
			if cl > c.value {
				return true
			}
		case "<":
			if cl < c.value {
				return true
			}
		case "=":
			if cl == c.value {
				return true
			}
		}
	}
	return false
}

// CompiledURLRule is an immutable pre-compiled URL/header rule.
type CompiledURLRule struct {
	ID                  string
	Name                string
	Target              string
	HeaderName          string
	MatchType           string
	Negate              bool
	Patterns            []string
	LowerPats           []string
	Regexes             []*regexp.Regexp
	ContentLengthChecks []contentLengthCheck
	Methods             map[string]struct{}
	IncludeHosts        hostMatcher
	ExcludeHosts        hostMatcher
	LowerIncludePaths   []string
	LowerExcludePaths   []string
	IncludeCountries    []string
	ExcludeCountries    []string
	IncludeASNs         []string
	ExcludeASNs         []string
	IncludeCIDRs        *bart.Lite
	ExcludeCIDRs        *bart.Lite
	Action              string
	BlockStatus         int
	ChallengeDifficulty int
	RateLimitRequests   int
	RateLimitWindowSec  int
	ExpiresAt           int64
	DryRun              bool
}

// MatcherState is an immutable snapshot swapped atomically via atomic.Pointer.
type MatcherState struct {
	ETag            string
	trustedProxies  *bart.Lite
	cfProxies       *bart.Lite
	allowlist       *bart.Lite
	bannedIPs       map[netip.Addr]struct{}
	bannedCIDRs     *bart.Lite
	challengedIPs      map[netip.Addr]struct{}
	challengedCIDRs    *bart.Lite
	challengedIPDiff   map[netip.Addr]int
	challengedCIDRDiff []cidrDifficultyEntry
	geoTries        map[string]*bart.Lite
	asnTries        map[string]*bart.Lite
	urlRules        []CompiledURLRule
	pow             CompiledPowConfig
	hasPathRule     bool
	hasQueryRule    bool
	hasCombinedRule bool
	hasUARule       bool
}

func rulePrecedence(r CompiledURLRule) int {
	if r.DryRun {
		return 6
	}
	switch r.Action {
	case "allow":
		return 0
	case "instant_ban":
		return 1
	case "block_and_count":
		return 2
	case "block":
		return 3
	case "challenge":
		return 4
	case "log_only":
		return 5
	default:
		return 7
	}
}

// BuildMatcherState compiles a SyncPayload into an immutable MatcherState.
func BuildMatcherState(p SyncPayload) *MatcherState {
	return BuildMatcherStateWithLogger(p, nil)
}

// BuildMatcherStateWithLogger compiles a SyncPayload and logs any invalid RE2 patterns.
func BuildMatcherStateWithLogger(p SyncPayload, logger *zap.Logger) *MatcherState {
	tp := &bart.Lite{}
	for _, s := range p.TrustedProxies {
		if pfx, err := parsePrefixClean(s); err == nil {
			tp.Insert(pfx)
		}
	}

	cf := &bart.Lite{}
	for _, s := range p.CloudflareProxies {
		if pfx, err := parsePrefixClean(s); err == nil {
			cf.Insert(pfx)
		}
	}

	al := &bart.Lite{}
	for _, s := range p.Allowlist {
		if pfx, err := parsePrefixClean(s); err == nil {
			al.Insert(pfx)
		}
	}

	bannedIPs := make(map[netip.Addr]struct{}, len(p.Decisions.IPs))
	for _, s := range p.Decisions.IPs {
		if addr, err := parseAddrClean(s); err == nil {
			bannedIPs[addr] = struct{}{}
		}
	}

	bannedCIDRs := &bart.Lite{}
	for _, s := range p.Decisions.CIDRs {
		if pfx, err := parsePrefixClean(s); err == nil {
			bannedCIDRs.Insert(pfx)
		}
	}

	challengedIPs := make(map[netip.Addr]struct{}, len(p.Decisions.ChallengeIPs))
	for _, s := range p.Decisions.ChallengeIPs {
		if addr, err := parseAddrClean(s); err == nil {
			challengedIPs[addr] = struct{}{}
		}
	}

	challengedCIDRs := &bart.Lite{}
	for _, s := range p.Decisions.ChallengeCIDRs {
		if pfx, err := parsePrefixClean(s); err == nil {
			challengedCIDRs.Insert(pfx)
		}
	}

	var challengedIPDiff map[netip.Addr]int
	var challengedCIDRDiff []cidrDifficultyEntry
	if len(p.Decisions.ChallengeDifficulties) > 0 {
		challengedIPDiff = make(map[netip.Addr]int)
		for target, diff := range p.Decisions.ChallengeDifficulties {
			if diff < minPowDifficulty || diff > maxPowDifficulty {
				continue
			}
			if strings.Contains(target, "/") {
				if pfx, err := parsePrefixClean(target); err == nil {
					challengedCIDRDiff = append(challengedCIDRDiff, cidrDifficultyEntry{
						prefix:     pfx,
						difficulty: diff,
					})
				}
			} else if addr, err := parseAddrClean(target); err == nil {
				if prev := challengedIPDiff[addr]; diff > prev {
					challengedIPDiff[addr] = diff
				}
			}
		}
	}

	geoTries := make(map[string]*bart.Lite, len(p.GeoCIDRs))
	for cc, cidrList := range p.GeoCIDRs {
		up := strings.ToUpper(strings.TrimSpace(cc))
		if up == "" || len(cidrList) == 0 {
			continue
		}
		tr := &bart.Lite{}
		inserted := false
		for _, s := range cidrList {
			if pfx, err := parsePrefixClean(s); err == nil {
				tr.Insert(pfx)
				inserted = true
			}
		}
		if inserted {
			geoTries[up] = tr
		}
	}

	asnTries := make(map[string]*bart.Lite, len(p.ASNCIDRs))
	for asn, cidrList := range p.ASNCIDRs {
		up := strings.ToUpper(strings.TrimSpace(asn))
		if up == "" || len(cidrList) == 0 {
			continue
		}
		tr := &bart.Lite{}
		inserted := false
		for _, s := range cidrList {
			if pfx, err := parsePrefixClean(s); err == nil {
				tr.Insert(pfx)
				inserted = true
			}
		}
		if inserted {
			asnTries[up] = tr
		}
	}

	powCfg := compilePowConfig(p.Pow)

	var hasPathRule, hasQueryRule, hasCombinedRule, hasUARule bool
	rules := make([]CompiledURLRule, 0, len(p.URLRules))
	for _, r := range p.URLRules {
		var methods map[string]struct{}
		if len(r.Methods) > 0 {
			methods = make(map[string]struct{}, len(r.Methods))
			for _, m := range r.Methods {
				up := strings.ToUpper(strings.TrimSpace(m))
				if up != "" {
					methods[up] = struct{}{}
				}
			}
		}
		headerName := ""
		if r.Target == "header" {
			headerName = http.CanonicalHeaderKey(strings.TrimSpace(r.HeaderName))
		} else if r.Target == "cookie" {
			headerName = strings.TrimSpace(r.HeaderName)
		}

		var lowerIncPaths, lowerExcPaths []string
		for _, lp := range r.IncludePaths {
			clean := strings.ToLower(strings.TrimSpace(lp))
			if clean != "" {
				lowerIncPaths = append(lowerIncPaths, clean)
			}
		}
		for _, lp := range r.ExcludePaths {
			clean := strings.ToLower(strings.TrimSpace(lp))
			if clean != "" {
				lowerExcPaths = append(lowerExcPaths, clean)
			}
		}

		var incCountries, excCountries []string
		for _, cc := range r.IncludeCountries {
			up := strings.ToUpper(strings.TrimSpace(cc))
			if up != "" {
				incCountries = append(incCountries, up)
			}
		}
		for _, cc := range r.ExcludeCountries {
			up := strings.ToUpper(strings.TrimSpace(cc))
			if up != "" {
				excCountries = append(excCountries, up)
			}
		}

		var incASNs, excASNs []string
		for _, asn := range r.IncludeASNs {
			up := strings.ToUpper(strings.TrimSpace(asn))
			if up != "" {
				incASNs = append(incASNs, up)
			}
		}
		for _, asn := range r.ExcludeASNs {
			up := strings.ToUpper(strings.TrimSpace(asn))
			if up != "" {
				excASNs = append(excASNs, up)
			}
		}

		var incCIDRs, excCIDRs *bart.Lite
		if len(r.IncludeCIDRs) > 0 {
			tr := &bart.Lite{}
			for _, s := range r.IncludeCIDRs {
				if pfx, err := parsePrefixClean(s); err == nil {
					tr.Insert(pfx)
				}
			}
			incCIDRs = tr
		}
		if len(r.ExcludeCIDRs) > 0 {
			tr := &bart.Lite{}
			for _, s := range r.ExcludeCIDRs {
				if pfx, err := parsePrefixClean(s); err == nil {
					tr.Insert(pfx)
				}
			}
			excCIDRs = tr
		}

		bStatus := r.BlockStatus
		if bStatus < 400 || bStatus > 599 {
			bStatus = 0
		}

		compiled := CompiledURLRule{
			ID:                  r.ID,
			Name:                r.Name,
			Target:              r.Target,
			HeaderName:          headerName,
			MatchType:           r.MatchType,
			Negate:              r.Negate,
			Methods:             methods,
			IncludeHosts:        compileHostMatcher(r.IncludeHosts),
			ExcludeHosts:        compileHostMatcher(r.ExcludeHosts),
			LowerIncludePaths:   lowerIncPaths,
			LowerExcludePaths:   lowerExcPaths,
			IncludeCountries:    incCountries,
			ExcludeCountries:    excCountries,
			IncludeASNs:         incASNs,
			ExcludeASNs:         excASNs,
			IncludeCIDRs:        incCIDRs,
			ExcludeCIDRs:        excCIDRs,
			Action:              r.Action,
			BlockStatus:         bStatus,
			ChallengeDifficulty: r.ChallengeDifficulty,
			RateLimitRequests:   r.RateLimitRequests,
			RateLimitWindowSec:  r.RateLimitWindowSec,
			ExpiresAt:           r.ExpiresAt,
			DryRun:              r.DryRun,
		}
		if r.MatchType != "missing" {
			for _, pat := range r.Patterns {
				if pat == "" && (r.MatchType == "prefix" || r.MatchType == "contains_ci" || r.MatchType == "regex") {
					if logger != nil {
						logger.Warn(
							"skipping empty pattern in url_rule",
							zap.String("rule_id", r.ID),
							zap.String("match_type", r.MatchType),
						)
					}
					continue
				}
				if r.Target == "content_length" {
					if chk, ok := parseContentLengthCheck(pat); ok {
						compiled.Patterns = append(compiled.Patterns, pat)
						compiled.ContentLengthChecks = append(compiled.ContentLengthChecks, chk)
					}
					continue
				}
				if r.MatchType == "regex" {
					if re, err := regexp.Compile(pat); err == nil {
						compiled.Patterns = append(compiled.Patterns, pat)
						compiled.LowerPats = append(compiled.LowerPats, strings.ToLower(pat))
						compiled.Regexes = append(compiled.Regexes, re)
					} else if logger != nil {
						logger.Warn(
							"skipping invalid RE2 regex pattern in url_rule",
							zap.String("rule_id", r.ID),
							zap.String("pattern", pat),
							zap.Error(err),
						)
					}
					continue
				}
				compiled.Patterns = append(compiled.Patterns, pat)
				compiled.LowerPats = append(compiled.LowerPats, strings.ToLower(pat))
			}
			if len(compiled.Patterns) == 0 || (r.MatchType == "regex" && len(compiled.Regexes) == 0) {
				continue
			}
			if r.Target == "content_length" && len(compiled.ContentLengthChecks) == 0 {
				continue
			}
		}
		switch r.Target {
		case "path":
			hasPathRule = true
		case "query":
			hasQueryRule = true
		case "path_and_query":
			hasCombinedRule = true
		case "user_agent":
			hasUARule = true
		}
		rules = append(rules, compiled)
	}

	sort.SliceStable(rules, func(i, j int) bool {
		pi, pj := rulePrecedence(rules[i]), rulePrecedence(rules[j])
		if pi != pj {
			return pi < pj
		}
		return rules[i].ID < rules[j].ID
	})

	return &MatcherState{
		ETag:            p.ETag,
		trustedProxies:  tp,
		cfProxies:       cf,
		allowlist:       al,
		bannedIPs:       bannedIPs,
		bannedCIDRs:     bannedCIDRs,
		challengedIPs:      challengedIPs,
		challengedCIDRs:    challengedCIDRs,
		challengedIPDiff:   challengedIPDiff,
		challengedCIDRDiff: challengedCIDRDiff,
		geoTries:        geoTries,
		asnTries:        asnTries,
		urlRules:        rules,
		pow:             powCfg,
		hasPathRule:     hasPathRule,
		hasQueryRule:    hasQueryRule,
		hasCombinedRule: hasCombinedRule,
		hasUARule:       hasUARule,
	}
}

func parsePrefixClean(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
			// Mapped IPv4-in-IPv6 prefix (/96..128): adjust bits to native IPv4 (/0..32)
			return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96).Masked(), nil
		}
		return pfx.Masked(), nil
	}
	addr, err := parseAddrClean(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func (m *MatcherState) IsTrustedProxy(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() || m.trustedProxies == nil {
		return false
	}
	return m.trustedProxies.Contains(ip.Unmap().WithZone(""))
}

func (m *MatcherState) IsCloudflareProxy(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() || m.cfProxies == nil {
		return false
	}
	return m.cfProxies.Contains(ip.Unmap().WithZone(""))
}

func (m *MatcherState) IsAllowlisted(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() || m.allowlist == nil {
		return false
	}
	return m.allowlist.Contains(ip.Unmap().WithZone(""))
}

func (m *MatcherState) IsBanned(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() {
		return false
	}
	u := ip.Unmap().WithZone("")
	if _, ok := m.bannedIPs[u]; ok {
		return true
	}
	if m.bannedCIDRs != nil && m.bannedCIDRs.Contains(u) {
		return true
	}
	return false
}

func (m *MatcherState) IsChallenged(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() {
		return false
	}
	u := ip.Unmap().WithZone("")
	if _, ok := m.challengedIPs[u]; ok {
		return true
	}
	if m.challengedCIDRs != nil && m.challengedCIDRs.Contains(u) {
		return true
	}
	return false
}

// ChallengeDifficultyFor returns the highest scenario/decision-specific challenge difficulty
// configured for ip (exact IP or matching CIDR), or 0 to use the global default difficulty.
func (m *MatcherState) ChallengeDifficultyFor(ip netip.Addr) int {
	if m == nil || !ip.IsValid() {
		return 0
	}
	u := ip.Unmap().WithZone("")
	best := 0
	if m.challengedIPDiff != nil {
		if d := m.challengedIPDiff[u]; d > best {
			best = d
		}
	}
	for _, entry := range m.challengedCIDRDiff {
		if entry.prefix.Contains(u) && entry.difficulty > best {
			best = entry.difficulty
		}
	}
	return best
}

const maxInspectCandidateLen = 65536

func capInspectLen(s string) string {
	if len(s) <= maxInspectCandidateLen {
		return s
	}
	return s[:maxInspectCandidateLen]
}

// appendBoundedInspectCandidates appends s when within maxInspectCandidateLen,
// or both its head and tail slices when oversized so payloads padded past 64 KiB
// cannot evade WAF inspection while keeping per-rule scan work bounded.
func appendBoundedInspectCandidates(dst []string, s string) []string {
	if len(s) <= maxInspectCandidateLen {
		return append(dst, s)
	}
	dst = append(dst, s[:maxInspectCandidateLen])
	return append(dst, s[len(s)-maxInspectCandidateLen:])
}

// hasSuspiciousPathEncoding returns true if the raw or decoded request path contains
// percent-encoding, backslashes, null bytes, semicolon path params, dot-dot traversal, or duplicate slashes.
// Such paths must never be granted exemptions (PoW exemptions, bypass_paths, allow rules, or ExcludePaths).
func hasSuspiciousPathEncoding(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	for _, p := range [...]string{r.URL.RawPath, r.URL.Path} {
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "%\\\x00;") || strings.Contains(p, "..") || strings.Contains(p, "//") {
			return true
		}
	}
	return false
}

// pathMatchesPrefixBounded matches prefixes on path-segment boundaries so "/healthz"
// matches "/healthz" and "/healthz/live" but never "/healthz-admin", and file-like
// prefixes with extensions (e.g. "/robots.txt") require exact match.
func pathMatchesPrefixBounded(lowerPath, pfx string) bool {
	if pfx == "" {
		return false
	}
	if pfx == "/" {
		return strings.HasPrefix(lowerPath, "/")
	}
	if strings.HasSuffix(pfx, "/") {
		return strings.HasPrefix(lowerPath, pfx)
	}
	if lowerPath == pfx {
		return true
	}
	if strings.Contains(path.Base(pfx), ".") {
		return false
	}
	return strings.HasPrefix(lowerPath, pfx+"/")
}

// canonicalCleanPath normalizes a request path with 2-pass percent-decoding and path cleaning
// so path-traversal tricks like /robots.txt/../admin cannot falsely match exempt prefixes.
func canonicalCleanPath(r *http.Request) string {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	if rawPath == "" {
		return "/"
	}
	rawPath = capInspectLen(rawPath)
	if rawPath == r.URL.Path && isSimpleCleanPath(rawPath) {
		return rawPath
	}
	d1 := decodePercentPass(rawPath, false)
	d2 := decodePercentPass(d1, false)
	return cleanURLPath(d2)
}

func isPowExemptByLists(r *http.Request, exemptStatic bool, exemptPaths []string, exemptUAs []string) bool {
	if !hasSuspiciousPathEncoding(r) {
		cleanPath := canonicalCleanPath(r)
		if exemptStatic && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isStaticAssetPath(cleanPath) {
			return true
		}
		if len(exemptPaths) > 0 {
			lowerPath := strings.ToLower(cleanPath)
			for _, ep := range exemptPaths {
				if pathMatchesPrefixBounded(lowerPath, ep) {
					return true
				}
			}
		}
	}
	if len(exemptUAs) > 0 && r != nil {
		// Require exactly one User-Agent header so a second malicious header cannot piggyback on an exempt first UA.
		uaVals := r.Header.Values("User-Agent")
		if len(uaVals) == 1 {
			lowerUA := strings.ToLower(uaVals[0])
			for _, eua := range exemptUAs {
				if eua != "" && strings.Contains(lowerUA, eua) {
					return true
				}
			}
		}
	}
	return false
}

// MatchPowPolicy selects the most-specific enabled Compute Challenge policy for host:
// exact host (2) > wildcard *.example.com (1) > catch-all (0), tie-broken by difficulty DESC then ID ASC.
func (m *MatcherState) MatchPowPolicy(r *http.Request, host string) (matched bool, exempt bool, dryRun bool, difficulty int, interactive bool, policyID string) {
	if m == nil || len(m.pow.Policies) == 0 {
		return false, false, false, 0, false, ""
	}
	bestIdx := -1
	bestSpec := -1
	for i := range m.pow.Policies {
		pol := &m.pow.Policies[i]
		if !pol.ExcludeHosts.isEmpty() && pol.ExcludeHosts.matches(host) {
			continue
		}
		spec := 0
		if !pol.IncludeHosts.isEmpty() {
			spec = pol.IncludeHosts.matchSpecificity(host)
			if spec == 0 {
				continue
			}
		}
		if bestIdx == -1 ||
			spec > bestSpec ||
			(spec == bestSpec && pol.Difficulty > m.pow.Policies[bestIdx].Difficulty) ||
			(spec == bestSpec && pol.Difficulty == m.pow.Policies[bestIdx].Difficulty && pol.ID < m.pow.Policies[bestIdx].ID) {
			bestIdx = i
			bestSpec = spec
		}
	}
	if bestIdx == -1 {
		return false, false, false, 0, false, ""
	}
	win := &m.pow.Policies[bestIdx]
	isExempt := isPowExemptByLists(r, win.ExemptStatic, win.ExemptPaths, win.ExemptUserAgents)
	return true, isExempt, win.DryRun, win.Difficulty, win.Interactive, win.ID
}

func matchesAnyTrie(ip netip.Addr, codes []string, tries map[string]*bart.Lite) bool {
	if !ip.IsValid() || len(codes) == 0 || len(tries) == 0 {
		return false
	}
	u := ip.Unmap().WithZone("")
	for _, code := range codes {
		if tr, ok := tries[code]; ok && tr != nil && tr.Contains(u) {
			return true
		}
	}
	return false
}

func pathMatchesAnyPrefix(lowerPath string, prefixes []string) bool {
	for _, pfx := range prefixes {
		if pathMatchesPrefixBounded(lowerPath, pfx) {
			return true
		}
	}
	return false
}

// MatchURLRule evaluates all compiled URL/header rules against normalized request fields.
func (m *MatcherState) MatchURLRule(r *http.Request) (CompiledURLRule, bool) {
	return m.MatchURLRuleWithContext(r, netip.Addr{}, time.Now().Unix(), nil)
}

// MaxBodyBytesLimit returns the strictest max-body-bytes cap (including 0 bytes for `> 0` / `>= 1`)
// from active blocking content_length rules when the request has an unknown Content-Length (e.g. chunked / H2 / H3).
func (m *MatcherState) MaxBodyBytesLimit(r *http.Request, clientIP netip.Addr, nowUnix int64) (int64, bool) {
	if m == nil || r == nil || r.ContentLength >= 0 || len(m.urlRules) == 0 {
		return 0, false
	}
	host := normalizeHost(r.Host)
	var cleanIP netip.Addr
	if clientIP.IsValid() {
		cleanIP = clientIP.Unmap().WithZone("")
	}
	suspiciousPath := hasSuspiciousPathEncoding(r)
	var lowerPaths []string
	var cleanPathLower string
	var cleanPathReady bool

	var strictest int64
	hasLimit := false
	for _, rule := range m.urlRules {
		if rule.Target != "content_length" || rule.DryRun || rule.Negate || rule.MatchType == "missing" {
			continue
		}
		if rule.Action != "block" && rule.Action != "block_and_count" && rule.Action != "instant_ban" {
			continue
		}
		if rule.ExpiresAt > 0 && nowUnix > 0 && nowUnix >= rule.ExpiresAt {
			continue
		}
		if len(rule.Methods) > 0 {
			if _, ok := rule.Methods[strings.ToUpper(r.Method)]; !ok {
				continue
			}
		}
		if !rule.IncludeHosts.isEmpty() && !rule.IncludeHosts.matches(host) {
			continue
		}
		if !rule.ExcludeHosts.isEmpty() && rule.ExcludeHosts.matches(host) {
			continue
		}
		if len(rule.LowerIncludePaths) > 0 {
			if lowerPaths == nil {
				lowerPaths = lowerSlice(normalizedPathCandidates(r))
			}
			incMatched := false
			for _, lp := range lowerPaths {
				if pathMatchesAnyPrefix(lp, rule.LowerIncludePaths) {
					incMatched = true
					break
				}
			}
			if !incMatched {
				continue
			}
		}
		if len(rule.LowerExcludePaths) > 0 && !suspiciousPath {
			if !cleanPathReady {
				cleanPathLower = strings.ToLower(canonicalCleanPath(r))
				cleanPathReady = true
			}
			if pathMatchesAnyPrefix(cleanPathLower, rule.LowerExcludePaths) {
				continue
			}
		}
		if rule.IncludeCIDRs != nil && (!cleanIP.IsValid() || !rule.IncludeCIDRs.Contains(cleanIP)) {
			continue
		}
		if rule.ExcludeCIDRs != nil && cleanIP.IsValid() && rule.ExcludeCIDRs.Contains(cleanIP) {
			continue
		}
		if len(rule.IncludeCountries) > 0 && !matchesAnyTrie(cleanIP, rule.IncludeCountries, m.geoTries) {
			continue
		}
		if len(rule.ExcludeCountries) > 0 && matchesAnyTrie(cleanIP, rule.ExcludeCountries, m.geoTries) {
			continue
		}
		if len(rule.IncludeASNs) > 0 && !matchesAnyTrie(cleanIP, rule.IncludeASNs, m.asnTries) {
			continue
		}
		if len(rule.ExcludeASNs) > 0 && matchesAnyTrie(cleanIP, rule.ExcludeASNs, m.asnTries) {
			continue
		}
		for _, chk := range rule.ContentLengthChecks {
			var limit int64
			valid := false
			switch chk.op {
			case ">":
				if chk.value >= 0 {
					limit = chk.value
					valid = true
				}
			case ">=":
				if chk.value > 0 {
					limit = chk.value - 1
					valid = true
				}
			}
			if valid && (!hasLimit || limit < strictest) {
				strictest = limit
				hasLimit = true
			}
		}
	}
	return strictest, hasLimit
}

// MatchURLRuleWithContext evaluates compiled URL/header rules with client IP, timestamp, and edge rate limiter.
func (m *MatcherState) MatchURLRuleWithContext(r *http.Request, clientIP netip.Addr, nowUnix int64, rl *edgeRateLimiter) (CompiledURLRule, bool) {
	if m == nil || len(m.urlRules) == 0 {
		return CompiledURLRule{}, false
	}

	host := normalizeHost(r.Host)
	var cleanIP netip.Addr
	if clientIP.IsValid() {
		cleanIP = clientIP.Unmap().WithZone("")
	}

	var (
		pathCandidates     []string
		lowerPaths         []string
		queryCandidates    []string
		lowerQueries       []string
		combinedCandidates []string
		lowerCombined      []string
		cleanPathLower     string
		cleanPathReady     bool
		suspiciousPath     bool
		suspiciousReady    bool
		uaTargets          []string
		lowerUATargets     []string
		uaReady            bool
	)

	getPaths := func() []string {
		if pathCandidates == nil {
			pathCandidates = normalizedPathCandidates(r)
		}
		return pathCandidates
	}
	getLowerPaths := func() []string {
		if lowerPaths == nil {
			lowerPaths = lowerSlice(getPaths())
		}
		return lowerPaths
	}
	getQueries := func() []string {
		if queryCandidates == nil {
			queryCandidates = normalizedQueryCandidates(r)
		}
		return queryCandidates
	}
	getCombined := func() []string {
		if combinedCandidates == nil {
			combinedCandidates = buildAlignedCombinedCandidates(r)
		}
		return combinedCandidates
	}
	isSuspiciousPath := func() bool {
		if !suspiciousReady {
			suspiciousPath = hasSuspiciousPathEncoding(r)
			suspiciousReady = true
		}
		return suspiciousPath
	}

	for _, rule := range m.urlRules {
		if rule.ExpiresAt > 0 && nowUnix > 0 && nowUnix >= rule.ExpiresAt {
			continue
		}
		if len(rule.Methods) > 0 {
			if _, ok := rule.Methods[strings.ToUpper(r.Method)]; !ok {
				continue
			}
		}
		if !rule.IncludeHosts.isEmpty() && !rule.IncludeHosts.matches(host) {
			continue
		}
		if !rule.ExcludeHosts.isEmpty() && rule.ExcludeHosts.matches(host) {
			continue
		}
		isAllowRule := rule.Action == "allow"
		if isAllowRule && isSuspiciousPath() && (len(rule.LowerIncludePaths) > 0 || rule.Target == "path" || rule.Target == "path_and_query") {
			continue
		}
		if len(rule.LowerIncludePaths) > 0 {
			if isAllowRule {
				if !cleanPathReady {
					cleanPathLower = strings.ToLower(canonicalCleanPath(r))
					cleanPathReady = true
				}
				if !pathMatchesAnyPrefix(cleanPathLower, rule.LowerIncludePaths) {
					continue
				}
			} else {
				incMatched := false
				for _, lp := range getLowerPaths() {
					if pathMatchesAnyPrefix(lp, rule.LowerIncludePaths) {
						incMatched = true
						break
					}
				}
				if !incMatched {
					continue
				}
			}
		}
		if len(rule.LowerExcludePaths) > 0 && !isSuspiciousPath() {
			if !cleanPathReady {
				cleanPathLower = strings.ToLower(canonicalCleanPath(r))
				cleanPathReady = true
			}
			if pathMatchesAnyPrefix(cleanPathLower, rule.LowerExcludePaths) {
				continue
			}
		}
		if rule.IncludeCIDRs != nil && (!cleanIP.IsValid() || !rule.IncludeCIDRs.Contains(cleanIP)) {
			continue
		}
		if rule.ExcludeCIDRs != nil && cleanIP.IsValid() && rule.ExcludeCIDRs.Contains(cleanIP) {
			continue
		}
		if len(rule.IncludeCountries) > 0 && !matchesAnyTrie(cleanIP, rule.IncludeCountries, m.geoTries) {
			continue
		}
		if len(rule.ExcludeCountries) > 0 && matchesAnyTrie(cleanIP, rule.ExcludeCountries, m.geoTries) {
			continue
		}
		if len(rule.IncludeASNs) > 0 && !matchesAnyTrie(cleanIP, rule.IncludeASNs, m.asnTries) {
			continue
		}
		if len(rule.ExcludeASNs) > 0 && matchesAnyTrie(cleanIP, rule.ExcludeASNs, m.asnTries) {
			continue
		}

		needLower := rule.MatchType == "prefix" || rule.MatchType == "contains_ci"
		matched := false
		// For negated blocking rules, require ALL candidates/values to satisfy the positive
		// condition before inverting, so traversal (/api/../admin) or duplicate headers cannot
		// smuggle a non-matching value alongside a matching one.
		requireAll := rule.Negate && !isAllowRule
		matchFn := matchTargets
		if requireAll {
			matchFn = matchAllTargets
		}

		switch rule.Target {
		case "path":
			if isAllowRule {
				cp := canonicalCleanPath(r)
				if rule.MatchType == "missing" {
					matched = cp == ""
				} else {
					var lt []string
					if needLower {
						lt = []string{strings.ToLower(cp)}
					}
					matched = matchFn(rule, []string{cp}, lt)
				}
			} else {
				pc := getPaths()
				if rule.MatchType == "missing" {
					matched = len(pc) == 0 || (len(pc) == 1 && pc[0] == "")
				} else {
					var lt []string
					if needLower {
						lt = getLowerPaths()
					}
					matched = matchFn(rule, pc, lt)
				}
			}
		case "query":
			if rule.MatchType == "missing" {
				matched = r.URL == nil || r.URL.RawQuery == ""
			} else {
				qc := getQueries()
				var lt []string
				if needLower {
					if lowerQueries == nil {
						lowerQueries = lowerSlice(qc)
					}
					lt = lowerQueries
				}
				matched = matchFn(rule, qc, lt)
			}
		case "path_and_query":
			cc := getCombined()
			if rule.MatchType == "missing" {
				matched = len(cc) == 0
			} else {
				var lt []string
				if needLower {
					if lowerCombined == nil {
						lowerCombined = lowerSlice(cc)
					}
					lt = lowerCombined
				}
				matched = matchFn(rule, cc, lt)
			}
		case "user_agent":
			if !uaReady {
				rawVals := r.Header.Values("User-Agent")
				if len(rawVals) == 0 {
					uaTargets = []string{""}
				} else {
					uaTargets = make([]string, 0, len(rawVals))
					for _, v := range rawVals {
						uaTargets = appendBoundedInspectCandidates(uaTargets, v)
					}
				}
				lowerUATargets = lowerSlice(uaTargets)
				uaReady = true
			}
			if rule.MatchType == "missing" {
				allBlank := true
				for _, v := range uaTargets {
					if strings.TrimSpace(v) != "" {
						allBlank = false
						break
					}
				}
				matched = allBlank
			} else {
				matched = matchFn(rule, uaTargets, lowerUATargets)
			}
		case "header":
			if rule.HeaderName == "" {
				continue
			}
			rawVals := r.Header.Values(rule.HeaderName)
			if rule.MatchType == "missing" {
				matched = len(rawVals) == 0
				if !matched {
					allBlank := true
					for _, v := range rawVals {
						if strings.TrimSpace(v) != "" {
							allBlank = false
							break
						}
					}
					matched = allBlank
				}
			} else if len(rawVals) > 0 {
				vals := make([]string, 0, len(rawVals))
				for _, v := range rawVals {
					vals = appendBoundedInspectCandidates(vals, v)
				}
				var lt []string
				if needLower {
					lt = lowerSlice(vals)
				}
				matched = matchFn(rule, vals, lt)
			}
		case "http_version":
			proto := r.Proto
			if proto == "" {
				proto = "HTTP/1.1"
			}
			if rule.MatchType == "missing" {
				matched = false
			} else {
				t := []string{proto}
				var lt []string
				if needLower {
					lt = []string{strings.ToLower(proto)}
				}
				matched = matchFn(rule, t, lt)
			}
		case "content_length":
			rawCL := strings.TrimSpace(r.Header.Get("Content-Length"))
			cl := r.ContentLength
			if rawCL != "" {
				if parsedCL, err := strconv.ParseInt(rawCL, 10, 64); err == nil && parsedCL >= 0 {
					cl = parsedCL
				}
			}
			if rule.MatchType == "missing" {
				matched = rawCL == "" && cl <= 0
			} else if cl >= 0 {
				matched = evalContentLengthChecks(cl, rule.ContentLengthChecks)
			}
		case "cookie":
			if rule.HeaderName != "" {
				cookies := r.CookiesNamed(rule.HeaderName)
				if rule.MatchType == "missing" {
					allEmpty := true
					for _, c := range cookies {
						if c != nil && c.Value != "" {
							allEmpty = false
							break
						}
					}
					matched = allEmpty
				} else if len(cookies) > 0 {
					vals := make([]string, 0, len(cookies))
					for _, c := range cookies {
						if c != nil {
							vals = appendBoundedInspectCandidates(vals, c.Value)
						}
					}
					if len(vals) > 0 {
						var lt []string
						if needLower {
							lt = lowerSlice(vals)
						}
						matched = matchFn(rule, vals, lt)
					}
				}
			} else {
				rawVals := r.Header.Values("Cookie")
				if rule.MatchType == "missing" {
					allBlank := true
					for _, v := range rawVals {
						if strings.TrimSpace(v) != "" {
							allBlank = false
							break
						}
					}
					matched = allBlank
				} else if len(rawVals) > 0 {
					vals := make([]string, 0, len(rawVals))
					for _, v := range rawVals {
						vals = appendBoundedInspectCandidates(vals, v)
					}
					var lt []string
					if needLower {
						lt = lowerSlice(vals)
					}
					matched = matchFn(rule, vals, lt)
				}
			}
		default:
			continue
		}

		if rule.Negate {
			matched = !matched
		}
		if !matched {
			continue
		}

		if rule.RateLimitRequests > 0 && rule.RateLimitWindowSec > 0 {
			if rl == nil || !rl.Exceeds(rule.ID, cleanIP, rule.RateLimitRequests, rule.RateLimitWindowSec, nowUnix) {
				continue
			}
		}

		return rule, true
	}
	return CompiledURLRule{}, false
}

func lowerSlice(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = strings.ToLower(v)
	}
	return out
}

func matchSingleTarget(rule CompiledURLRule, target, lowerTarget string) bool {
	switch rule.MatchType {
	case "prefix":
		for _, pat := range rule.LowerPats {
			if strings.HasPrefix(lowerTarget, pat) {
				return true
			}
		}
	case "contains_ci":
		for _, pat := range rule.LowerPats {
			if strings.Contains(lowerTarget, pat) {
				return true
			}
		}
	case "exact":
		for _, pat := range rule.Patterns {
			if target == pat {
				return true
			}
		}
	case "regex":
		for _, re := range rule.Regexes {
			if re.MatchString(target) {
				return true
			}
		}
	}
	return false
}

func matchTargets(rule CompiledURLRule, targets []string, lowerTargets []string) bool {
	for i := range targets {
		lt := ""
		if i < len(lowerTargets) {
			lt = lowerTargets[i]
		}
		if matchSingleTarget(rule, targets[i], lt) {
			return true
		}
	}
	return false
}

// matchAllTargets returns true only if targets is non-empty and EVERY target matches at least one pattern.
func matchAllTargets(rule CompiledURLRule, targets []string, lowerTargets []string) bool {
	if len(targets) == 0 {
		return false
	}
	for i := range targets {
		lt := ""
		if i < len(lowerTargets) {
			lt = lowerTargets[i]
		}
		if !matchSingleTarget(rule, targets[i], lt) {
			return false
		}
	}
	return true
}

func isSimpleCleanPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	return !strings.ContainsAny(p, "%\\") &&
		!strings.Contains(p, "//") &&
		!strings.Contains(p, "/.")
}

func normalizedPathCandidates(r *http.Request) []string {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	if rawPath == "" {
		return []string{"/"}
	}
	rawPath = capInspectLen(rawPath)
	urlPath := capInspectLen(r.URL.Path)
	// Fast path: clean ASCII/UTF-8 path with no percent-encoding, backslashes, or dot segments.
	if rawPath == urlPath && isSimpleCleanPath(rawPath) {
		return []string{rawPath}
	}

	decoded1 := decodePercentPass(rawPath, false)
	decoded2 := decodePercentPass(decoded1, false)
	cleanDecoded2 := cleanURLPath(decoded2)
	cleanOrig := cleanURLPath(urlPath)

	paths := uniqueNonEmpty(rawPath, urlPath, decoded1, decoded2, cleanOrig, cleanDecoded2)
	if len(paths) == 0 {
		return []string{"/"}
	}
	return paths
}

func normalizedQueryCandidates(r *http.Request) []string {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return []string{""}
	}
	raw := r.URL.RawQuery
	bounded := appendBoundedInspectCandidates(nil, raw)
	if !strings.ContainsAny(raw, "%+") {
		return bounded
	}
	out := make([]string, 0, len(bounded)*3)
	for _, seg := range bounded {
		q1 := decodePercentPass(seg, true)
		q2 := decodePercentPass(q1, true)
		out = append(out, uniqueNonEmpty(seg, q1, q2)...)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// buildAlignedCombinedCandidates builds at most 4 aligned path?query representations
// (raw, URL.Path, 1x-decoded, 2x-decoded+cleaned) instead of an O(P*Q) Cartesian product.
func buildAlignedCombinedCandidates(r *http.Request) []string {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	if rawPath == "" {
		rawPath = "/"
	}
	rawPath = capInspectLen(rawPath)
	urlPath := capInspectLen(r.URL.Path)
	if urlPath == "" {
		urlPath = "/"
	}
	rawQuery := capInspectLen(r.URL.RawQuery)
	if rawQuery == "" {
		return normalizedPathCandidates(r)
	}

	joinPQ := func(p, q string) string {
		if q == "" {
			return p
		}
		return p + "?" + q
	}

	if rawPath == urlPath && isSimpleCleanPath(rawPath) && !strings.ContainsAny(rawQuery, "%+") {
		return []string{joinPQ(rawPath, rawQuery)}
	}

	p1 := decodePercentPass(rawPath, false)
	p2 := cleanURLPath(decodePercentPass(p1, false))
	q1 := decodePercentPass(rawQuery, true)
	q2 := decodePercentPass(q1, true)

	return uniqueNonEmpty(
		joinPQ(rawPath, rawQuery),
		joinPQ(urlPath, rawQuery),
		joinPQ(p1, q1),
		joinPQ(p2, q2),
	)
}

func cleanURLPath(p string) string {
	if p == "" {
		return "/"
	}
	// Replace backslashes before path.Clean so Windows-style traversal collapses too
	if strings.ContainsRune(p, '\\') {
		p = strings.ReplaceAll(p, "\\", "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	hadTrailingSlash := strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")
	cleaned := path.Clean(p)
	if hadTrailingSlash && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

// decodePercentPass performs a single lenient percent-decoding pass without failing on invalid % sequences.
func decodePercentPass(s string, plusAsSpace bool) string {
	if !strings.ContainsRune(s, '%') && (!plusAsSpace || !strings.ContainsRune(s, '+')) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if plusAsSpace && c == '+' {
			b.WriteByte(' ')
			continue
		}
		if c == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func uniqueNonEmpty(vals ...string) []string {
	out := make([]string, 0, len(vals))
	seen := make(map[string]struct{}, len(vals))
	for _, v := range vals {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(strings.ToLower(raw))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else {
		h = strings.Trim(h, "[]")
	}
	return strings.TrimRight(h, ".")
}
