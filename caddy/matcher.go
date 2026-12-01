package sarissa

import (
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strings"

	"github.com/gaissmai/bart"
)

// URLRulePayload mirrors the JSON url_rule object returned by GET /api/v1/sync.
type URLRulePayload struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Target       string   `json:"target"`
	MatchType    string   `json:"match_type"`
	Patterns     []string `json:"patterns"`
	ExcludeHosts []string `json:"exclude_hosts"`
	Action       string   `json:"action"`
	DryRun       bool     `json:"dry_run"`
}

// SyncPayload mirrors the JSON payload returned by GET /api/v1/sync.
type SyncPayload struct {
	ETag           string           `json:"etag"`
	TrustedProxies []string         `json:"trusted_proxies"`
	Allowlist      []string         `json:"allowlist"`
	Decisions      DecisionsPayload `json:"decisions"`
	URLRules       []URLRulePayload `json:"url_rules"`
}

type DecisionsPayload struct {
	IPs   []string `json:"ips"`
	CIDRs []string `json:"cidrs"`
}

// CompiledURLRule is an immutable pre-compiled URL/header rule.
type CompiledURLRule struct {
	ID           string
	Name         string
	Target       string
	MatchType    string
	Patterns     []string
	LowerPats    []string
	Regexes      []*regexp.Regexp
	ExcludeHosts map[string]struct{}
	Action       string
	DryRun       bool
}

// MatcherState is an immutable snapshot swapped atomically via atomic.Pointer.
type MatcherState struct {
	ETag           string
	trustedProxies *bart.Lite
	allowlist      *bart.Lite
	bannedIPs      map[netip.Addr]struct{}
	bannedCIDRs    *bart.Lite
	urlRules       []CompiledURLRule
}

// BuildMatcherState compiles a SyncPayload into an immutable MatcherState.
func BuildMatcherState(p SyncPayload) *MatcherState {
	tp := &bart.Lite{}
	for _, s := range p.TrustedProxies {
		if pfx, err := parsePrefixClean(s); err == nil {
			tp.Insert(pfx)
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

	rules := make([]CompiledURLRule, 0, len(p.URLRules))
	for _, r := range p.URLRules {
		ex := make(map[string]struct{}, len(r.ExcludeHosts))
		for _, h := range r.ExcludeHosts {
			clean := normalizeHost(h)
			if clean != "" {
				ex[clean] = struct{}{}
			}
		}
		compiled := CompiledURLRule{
			ID:           r.ID,
			Name:         r.Name,
			Target:       r.Target,
			MatchType:    r.MatchType,
			Patterns:     append([]string(nil), r.Patterns...),
			LowerPats:    make([]string, len(r.Patterns)),
			ExcludeHosts: ex,
			Action:       r.Action,
			DryRun:       r.DryRun,
		}
		for i, pat := range r.Patterns {
			compiled.LowerPats[i] = strings.ToLower(pat)
			if r.MatchType == "regex" {
				if re, err := regexp.Compile(pat); err == nil {
					compiled.Regexes = append(compiled.Regexes, re)
				}
			}
		}
		rules = append(rules, compiled)
	}

	return &MatcherState{
		ETag:           p.ETag,
		trustedProxies: tp,
		allowlist:      al,
		bannedIPs:      bannedIPs,
		bannedCIDRs:    bannedCIDRs,
		urlRules:       rules,
	}
}

func parsePrefixClean(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		addr := pfx.Addr().Unmap()
		if addr != pfx.Addr() {
			// Mapped IPv4-in-IPv6 prefix: adjust bits to native IPv4
			bits := pfx.Bits() - 96
			if bits < 0 {
				bits = 0
			}
			return netip.PrefixFrom(addr, bits).Masked(), nil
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
	return m.trustedProxies.Contains(ip.Unmap())
}

func (m *MatcherState) IsAllowlisted(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() || m.allowlist == nil {
		return false
	}
	return m.allowlist.Contains(ip.Unmap())
}

func (m *MatcherState) IsBanned(ip netip.Addr) bool {
	if m == nil || !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	if _, ok := m.bannedIPs[u]; ok {
		return true
	}
	if m.bannedCIDRs != nil && m.bannedCIDRs.Contains(u) {
		return true
	}
	return false
}

// MatchURLRule evaluates all compiled URL/header rules against normalized request fields.
func (m *MatcherState) MatchURLRule(r *http.Request) (CompiledURLRule, bool) {
	if m == nil || len(m.urlRules) == 0 {
		return CompiledURLRule{}, false
	}

	host := normalizeHost(r.Host)
	ua := r.UserAgent()
	pathCandidates, queryCandidates, combinedCandidates := normalizedRequestCandidates(r)

	for _, rule := range m.urlRules {
		if _, excluded := rule.ExcludeHosts[host]; excluded {
			continue
		}
		var targets []string
		switch rule.Target {
		case "path":
			targets = pathCandidates
		case "query":
			targets = queryCandidates
		case "path_and_query":
			targets = combinedCandidates
		case "user_agent":
			targets = []string{ua}
		default:
			continue
		}

		if matchTargets(rule, targets) {
			return rule, true
		}
	}
	return CompiledURLRule{}, false
}

func matchTargets(rule CompiledURLRule, targets []string) bool {
	switch rule.MatchType {
	case "prefix":
		for _, t := range targets {
			lt := strings.ToLower(t)
			for _, pat := range rule.LowerPats {
				if strings.HasPrefix(lt, pat) {
					return true
				}
			}
		}
	case "contains_ci":
		for _, t := range targets {
			lt := strings.ToLower(t)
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

func normalizedRequestCandidates(r *http.Request) (paths []string, queries []string, combined []string) {
	rawPath := r.URL.RawPath
	if rawPath == "" {
		rawPath = r.URL.Path
	}
	decoded1 := decodePercentPass(rawPath, false)
	decoded2 := decodePercentPass(decoded1, false)
	cleanDecoded2 := cleanURLPath(decoded2)
	cleanOrig := cleanURLPath(r.URL.Path)

	paths = uniqueNonEmpty(rawPath, r.URL.Path, decoded1, decoded2, cleanOrig, cleanDecoded2)
	if len(paths) == 0 {
		paths = []string{"/"}
	}

	rawQuery := r.URL.RawQuery
	if rawQuery == "" {
		queries = []string{""}
	} else {
		q1 := decodePercentPass(rawQuery, true)
		q2 := decodePercentPass(q1, true)
		queries = uniqueNonEmpty(rawQuery, q1, q2)
	}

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
	return paths, queries, combined
}

func cleanURLPath(p string) string {
	if p == "" {
		return "/"
	}
	// Replace backslashes before path.Clean so Windows-style traversal collapses too if needed
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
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
		return host
	}
	return h
}
