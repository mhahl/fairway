package fairway

import (
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"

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
	Patterns            []string `json:"patterns"`
	Methods             []string `json:"methods,omitempty"`
	IncludeHosts        []string `json:"include_hosts,omitempty"`
	ExcludeHosts        []string `json:"exclude_hosts"`
	Action              string   `json:"action"`
	ChallengeDifficulty int      `json:"challenge_difficulty,omitempty"`
	DryRun              bool     `json:"dry_run"`
}

// SyncPayload mirrors the JSON payload returned by GET /api/v1/sync.
type SyncPayload struct {
	ETag              string            `json:"etag"`
	TrustedProxies    []string          `json:"trusted_proxies"`
	CloudflareProxies []string          `json:"cloudflare_proxies"`
	Allowlist         []string          `json:"allowlist"`
	Decisions         DecisionsPayload  `json:"decisions"`
	URLRules          []URLRulePayload  `json:"url_rules"`
	Pow               *PowConfigPayload `json:"pow,omitempty"`
}

type DecisionsPayload struct {
	IPs            []string `json:"ips"`
	CIDRs          []string `json:"cidrs"`
	ChallengeIPs   []string `json:"challenge_ips,omitempty"`
	ChallengeCIDRs []string `json:"challenge_cidrs,omitempty"`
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

// CompiledURLRule is an immutable pre-compiled URL/header rule.
type CompiledURLRule struct {
	ID                  string
	Name                string
	Target              string
	HeaderName          string
	MatchType           string
	Patterns            []string
	LowerPats           []string
	Regexes             []*regexp.Regexp
	Methods             map[string]struct{}
	IncludeHosts        hostMatcher
	ExcludeHosts        hostMatcher
	Action              string
	ChallengeDifficulty int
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
	challengedIPs   map[netip.Addr]struct{}
	challengedCIDRs *bart.Lite
	urlRules        []CompiledURLRule
	pow             CompiledPowConfig
	hasPathRule     bool
	hasQueryRule    bool
	hasCombinedRule bool
	hasUARule       bool
}

func rulePrecedence(r CompiledURLRule) int {
	if r.DryRun {
		return 4
	}
	switch r.Action {
	case "instant_ban":
		return 0
	case "block_and_count":
		return 1
	case "challenge":
		return 2
	case "log_only":
		return 3
	default:
		return 5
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
		}
		compiled := CompiledURLRule{
			ID:                  r.ID,
			Name:                r.Name,
			Target:              r.Target,
			HeaderName:          headerName,
			MatchType:           r.MatchType,
			Methods:             methods,
			IncludeHosts:        compileHostMatcher(r.IncludeHosts),
			ExcludeHosts:        compileHostMatcher(r.ExcludeHosts),
			Action:              r.Action,
			ChallengeDifficulty: r.ChallengeDifficulty,
			DryRun:              r.DryRun,
		}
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
		challengedIPs:   challengedIPs,
		challengedCIDRs: challengedCIDRs,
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
	if rawPath == r.URL.Path && isSimpleCleanPath(rawPath) {
		return rawPath
	}
	d1 := decodePercentPass(rawPath, false)
	d2 := decodePercentPass(d1, false)
	return cleanURLPath(d2)
}

func isPowExemptByLists(r *http.Request, exemptStatic bool, exemptPaths []string, exemptUAs []string) bool {
	cleanPath := canonicalCleanPath(r)
	if exemptStatic && isStaticAssetPath(cleanPath) {
		return true
	}
	if len(exemptPaths) > 0 {
		lowerPath := strings.ToLower(cleanPath)
		for _, ep := range exemptPaths {
			if ep != "" && strings.HasPrefix(lowerPath, ep) {
				return true
			}
		}
	}
	if len(exemptUAs) > 0 {
		lowerUA := strings.ToLower(r.UserAgent())
		for _, eua := range exemptUAs {
			if eua != "" && strings.Contains(lowerUA, eua) {
				return true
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

// MatchURLRule evaluates all compiled URL/header rules against normalized request fields.
func (m *MatcherState) MatchURLRule(r *http.Request) (CompiledURLRule, bool) {
	if m == nil || len(m.urlRules) == 0 {
		return CompiledURLRule{}, false
	}

	host := normalizeHost(r.Host)

	var (
		pathCandidates     []string
		lowerPaths         []string
		queryCandidates    []string
		lowerQueries       []string
		combinedCandidates []string
		lowerCombined      []string
		uaTargets          [1]string
		lowerUATargets     [1]string
		uaReady            bool
	)

	if m.hasPathRule || m.hasCombinedRule {
		pathCandidates = normalizedPathCandidates(r)
	}
	if m.hasQueryRule || m.hasCombinedRule {
		queryCandidates = normalizedQueryCandidates(r)
	}
	if m.hasCombinedRule {
		combinedCandidates = buildCombinedCandidates(pathCandidates, queryCandidates)
	}

	for _, rule := range m.urlRules {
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
		var targets []string
		var lowerTargets []string
		needLower := rule.MatchType == "prefix" || rule.MatchType == "contains_ci"

		switch rule.Target {
		case "path":
			targets = pathCandidates
			if needLower {
				if lowerPaths == nil {
					lowerPaths = lowerSlice(pathCandidates)
				}
				lowerTargets = lowerPaths
			}
		case "query":
			targets = queryCandidates
			if needLower {
				if lowerQueries == nil {
					lowerQueries = lowerSlice(queryCandidates)
				}
				lowerTargets = lowerQueries
			}
		case "path_and_query":
			targets = combinedCandidates
			if needLower {
				if lowerCombined == nil {
					lowerCombined = lowerSlice(combinedCandidates)
				}
				lowerTargets = lowerCombined
			}
		case "user_agent":
			if !uaReady {
				uaTargets[0] = r.UserAgent()
				lowerUATargets[0] = strings.ToLower(uaTargets[0])
				uaReady = true
			}
			targets = uaTargets[:]
			lowerTargets = lowerUATargets[:]
		case "header":
			if rule.HeaderName == "" {
				continue
			}
			vals := r.Header.Values(rule.HeaderName)
			if len(vals) == 0 {
				continue
			}
			targets = vals
			if needLower {
				lowerTargets = lowerSlice(vals)
			}
		default:
			continue
		}

		if matchTargets(rule, targets, lowerTargets) {
			return rule, true
		}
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

func matchTargets(rule CompiledURLRule, targets []string, lowerTargets []string) bool {
	switch rule.MatchType {
	case "prefix":
		for _, lt := range lowerTargets {
			for _, pat := range rule.LowerPats {
				if strings.HasPrefix(lt, pat) {
					return true
				}
			}
		}
	case "contains_ci":
		for _, lt := range lowerTargets {
			for _, pat := range rule.LowerPats {
				if strings.Contains(lt, pat) {
					return true
				}
			}
		}
	case "exact":
		for _, t := range targets {
			for _, pat := range rule.Patterns {
				if t == pat {
					return true
				}
			}
		}
	case "regex":
		for _, t := range targets {
			for _, re := range rule.Regexes {
				if re.MatchString(t) {
					return true
				}
			}
		}
	}
	return false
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
	// Fast path: clean ASCII/UTF-8 path with no percent-encoding, backslashes, or dot segments.
	if rawPath == r.URL.Path && isSimpleCleanPath(rawPath) {
		return []string{rawPath}
	}

	decoded1 := decodePercentPass(rawPath, false)
	decoded2 := decodePercentPass(decoded1, false)
	cleanDecoded2 := cleanURLPath(decoded2)
	cleanOrig := cleanURLPath(r.URL.Path)

	paths := uniqueNonEmpty(rawPath, r.URL.Path, decoded1, decoded2, cleanOrig, cleanDecoded2)
	if len(paths) == 0 {
		return []string{"/"}
	}
	return paths
}

func normalizedQueryCandidates(r *http.Request) []string {
	rawQuery := r.URL.RawQuery
	if rawQuery == "" {
		return []string{""}
	}
	if !strings.ContainsAny(rawQuery, "%+") {
		return []string{rawQuery}
	}
	q1 := decodePercentPass(rawQuery, true)
	q2 := decodePercentPass(q1, true)
	return uniqueNonEmpty(rawQuery, q1, q2)
}

func buildCombinedCandidates(paths, queries []string) []string {
	if len(queries) == 1 && queries[0] == "" {
		return paths
	}
	if len(paths) == 1 && len(queries) == 1 {
		return []string{paths[0] + "?" + queries[0]}
	}
	combined := make([]string, 0, len(paths)*len(queries))
	seen := make(map[string]struct{}, len(paths)*len(queries))
	for _, p := range paths {
		for _, q := range queries {
			c := p
			if q != "" {
				c = p + "?" + q
			}
			if _, ok := seen[c]; !ok {
				seen[c] = struct{}{}
				combined = append(combined, c)
			}
		}
	}
	return combined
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
