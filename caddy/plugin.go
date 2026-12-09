package fairway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(new(App))
	caddy.RegisterModule(new(Middleware))
	httpcaddyfile.RegisterHandlerDirective("fairway", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("fairway", httpcaddyfile.Before, "header")
}

// App is the process-wide Fairway singleton managing enrollment, state sync, and event flushing.
type App struct {
	cfg          Config
	dataDir      string
	caddyVersion string
	logger       *zap.Logger
	httpClient   *http.Client

	credsMu sync.RWMutex
	creds   *Credentials

	state              atomic.Pointer[MatcherState]
	runtimeCfg         atomic.Pointer[RuntimeNodeConfig]
	localBans          *localBanCache
	rateLimiter        *edgeRateLimiter
	powReplay          *powReplayCache
	ephemeralPowSecret []byte
	nodeBlocked        atomic.Bool
	blockedDelta       atomic.Int64
	challengedDelta    atomic.Int64
	requestsDelta      atomic.Int64
	droppedEvents      atomic.Int64
	eventsCh           chan AccessEvent
	priorityEventsCh   chan AccessEvent

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// CaddyModule returns the Caddy module information.
func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "fairway",
		New: func() caddy.Module { return new(App) },
	}
}

// Provision configures the Fairway App singleton.
func (a *App) Provision(ctx caddy.Context) error {
	a.logger = ctx.Logger()
	a.cfg = LoadConfigFromEnv()
	a.dataDir = caddy.AppDataDir()
	_, a.caddyVersion = caddy.Version()
	a.httpClient = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	a.localBans = newLocalBanCache(localInstantBanTTL)
	a.rateLimiter = newEdgeRateLimiter()
	a.powReplay = newPowReplayCache()
	a.ephemeralPowSecret = make([]byte, 32)
	_, _ = rand.Read(a.ephemeralPowSecret)
	a.eventsCh = make(chan AccessEvent, eventQueueCapacity)
	a.priorityEventsCh = make(chan AccessEvent, priorityEventQueueCapacity)
	a.ctx, a.cancel = context.WithCancel(context.Background())

	// Load last persisted policy snapshot and node config immediately so restarts stay protected even if central is down.
	a.loadCachedState()
	a.loadCachedNodeConfig()

	if a.cfg.CentralURL != "" {
		if err := ValidateCentralURL(a.cfg.CentralURL, a.cfg.AllowInsecureHTTP); err != nil {
			a.logger.Error("fairway configuration error", zap.Error(err))
			return err
		}
	}
	return nil
}

// Start launches the background sync and event flusher goroutines.
func (a *App) Start() error {
	a.ensureStarted()
	return nil
}

func (a *App) ensureStarted() {
	a.lifecycleMu.Lock()
	if a.started || a.stopped {
		a.lifecycleMu.Unlock()
		return
	}
	if a.ctx == nil {
		a.ctx, a.cancel = context.WithCancel(context.Background())
	}
	a.started = true
	a.wg.Add(2)
	ctx := a.ctx
	a.lifecycleMu.Unlock()

	go func() {
		defer a.wg.Done()
		a.runSyncLoop(ctx)
	}()
	go func() {
		defer a.wg.Done()
		a.runFlusher(ctx)
	}()
}

// Stop shuts down background goroutines cleanly.
func (a *App) Stop() error {
	a.lifecycleMu.Lock()
	if a.stopped {
		a.lifecycleMu.Unlock()
		return nil
	}
	a.stopped = true
	cancel := a.cancel
	wasStarted := a.started
	a.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if wasStarted {
		a.wg.Wait()
	}
	return nil
}

// Cleanup stops background goroutines when Caddy unloads the app during config reloads.
func (a *App) Cleanup() error {
	return a.Stop()
}

func (a *App) getCredentials() *Credentials {
	a.credsMu.RLock()
	defer a.credsMu.RUnlock()
	if a.creds == nil {
		return nil
	}
	cp := *a.creds
	return &cp
}

func (a *App) setCredentials(c *Credentials) {
	a.credsMu.Lock()
	defer a.credsMu.Unlock()
	if c == nil {
		a.creds = nil
		return
	}
	cp := *c
	a.creds = &cp
}

func (a *App) clearCredentialsIfMatching(usedAPIKey string) {
	a.credsMu.Lock()
	defer a.credsMu.Unlock()
	if a.creds != nil && a.creds.APIKey == usedAPIKey {
		a.creds = nil
	}
}

// Middleware is the per-site Caddy HTTP handler delegating to the shared Fairway App.
type Middleware struct {
	DryRun               bool     `json:"dry_run,omitempty"`
	Disabled             bool     `json:"disabled,omitempty"`
	Challenge            bool     `json:"challenge,omitempty"`
	ChallengeDifficulty  int      `json:"challenge_difficulty,omitempty"`
	ChallengeInteractive bool     `json:"challenge_interactive,omitempty"`
	ExemptPaths          []string `json:"exempt_paths,omitempty"`

	app                 *App
	compiledExemptPaths []string
}

// CaddyModule returns the Caddy module information.
func (Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.fairway",
		New: func() caddy.Module { return new(Middleware) },
	}
}

// Provision links the middleware to the shared Fairway App singleton.
func (m *Middleware) Provision(ctx caddy.Context) error {
	if m.Disabled {
		return nil
	}
	appRaw, err := ctx.App("fairway")
	if err != nil {
		return err
	}
	app, ok := appRaw.(*App)
	if !ok {
		return fmt.Errorf("fairway app has unexpected type %T", appRaw)
	}
	m.app = app
	m.compiledExemptPaths = m.buildExemptPaths()
	return nil
}

func (m *Middleware) buildExemptPaths() []string {
	seen := make(map[string]struct{}, len(defaultPowExemptPaths)+len(m.ExemptPaths))
	out := make([]string, 0, len(defaultPowExemptPaths)+len(m.ExemptPaths))
	for _, p := range defaultPowExemptPaths {
		seen[p] = struct{}{}
		out = append(out, p)
	}
	for _, raw := range m.ExemptPaths {
		clean := strings.ToLower(strings.TrimSpace(raw))
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func (m *Middleware) getExemptPaths() []string {
	if len(m.compiledExemptPaths) > 0 {
		return m.compiledExemptPaths
	}
	return m.buildExemptPaths()
}

const acmeChallengePrefix = "/.well-known/acme-challenge/"

func isValidACMEChallengePath(p string) bool {
	if !strings.HasPrefix(p, acmeChallengePrefix) {
		return false
	}
	if strings.ContainsAny(p, "%\\") || strings.Contains(p, "..") {
		return false
	}
	token := p[len(acmeChallengePrefix):]
	if token == "" {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isACMEHTTP01Challenge(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if !isValidACMEChallengePath(r.URL.Path) {
		return false
	}
	if r.URL.RawPath != "" && !isValidACMEChallengePath(r.URL.RawPath) {
		return false
	}
	return true
}

// ServeHTTP enforces allowlists, IP/CIDR bans, and URL/header rules zero-copy and lock-free.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if m.Disabled || m.app == nil {
		return next.ServeHTTP(w, r)
	}

	// Invariant 4: Always exempt valid ACME HTTP-01 challenges.
	if isACMEHTTP01Challenge(r) {
		return next.ServeHTTP(w, r)
	}

	a := m.app
	if a.cfg.CentralURL != "" {
		a.ensureStarted()
	}

	host := normalizeHost(r.Host)
	runtimeCfg := a.runtimeCfg.Load()
	if runtimeCfg != nil && runtimeCfg.ShouldBypassRequest(host, r) {
		return next.ServeHTTP(w, r)
	}

	a.requestsDelta.Add(1)

	state := a.state.Load()
	clientIP := resolveClientIP(r, state)
	clientIPStr := ""
	if clientIP.IsValid() {
		clientIPStr = clientIP.String()
	}

	effCfg := a.effectiveConfig()
	allowlisted := state != nil && clientIP.IsValid() && state.IsAllowlisted(clientIP)
	effectiveDryRun := effCfg.DryRun || m.DryRun

	action := "allow"
	matchedRuleID := ""
	nowUnix := time.Now().Unix()
	ua := r.UserAgent()
	evHost := truncateString(host, maxEventHostLen)
	evPath := truncateString(r.URL.Path, maxEventPathLen)
	evQuery := truncateString(r.URL.RawQuery, maxEventQueryLen)
	evUA := truncateString(ua, maxEventUALen)

	if !allowlisted && (state != nil || a.localBans != nil) {
		stateBanned := state != nil && clientIP.IsValid() && state.IsBanned(clientIP)
		localBanned := !stateBanned && clientIP.IsValid() && a.localBans != nil && a.localBans.IsBanned(clientIP, nowUnix)
		if stateBanned || localBanned {
			banRuleID := "decision_ban"
			if localBanned {
				banRuleID = "local_ban"
			}
			if !effectiveDryRun {
				refID := newRefID()
				writeBlockResponse(w, r, effCfg.BlockMode, effCfg.BlockStatus, refID)
				a.blockedDelta.Add(1)
				a.enqueueEvent(AccessEvent{
					Ts:        nowUnix,
					IP:        clientIPStr,
					Host:      evHost,
					Method:    r.Method,
					Path:      evPath,
					Query:     evQuery,
					Status:    effCfg.BlockStatus,
					LatencyMs: 0,
					UA:        evUA,
					RuleID:    banRuleID,
					Action:    "blocked",
					RefID:     refID,
				})
				return nil
			}
			matchedRuleID = banRuleID
			action = "dry_run_block"
		}
	}

	// Internal PoW verification endpoint (hard-banned IPs were already blocked above).
	if r.URL.Path == powVerifyPath {
		a.handlePowVerify(w, r, state, clientIP, clientIPStr, host, ua, nowUnix)
		return nil
	}

	if !allowlisted && action != "dry_run_block" {
		powCfg, powSecret := a.activePowConfig(state)
		needChallenge := false
		dryRunChallenge := false
		ruleBypassed := false
		reqDifficulty := 0
		reqInteractive := false
		challengeRuleID := ""

		if state != nil {
			if rule, matched := state.MatchURLRuleWithContext(r, clientIP, nowUnix, a.rateLimiter); matched {
				if rule.Action == "allow" {
					if !rule.DryRun && !effectiveDryRun {
						ruleBypassed = true
						matchedRuleID = rule.ID
						action = "rule_allow"
					} else {
						matchedRuleID = rule.ID
						action = "dry_run_rule"
					}
				} else if rule.Action == "instant_ban" || rule.Action == "block_and_count" || rule.Action == "block" {
					if !rule.DryRun && !effectiveDryRun {
						if rule.Action == "instant_ban" && clientIP.IsValid() && a.localBans != nil {
							a.localBans.Add(clientIP, nowUnix)
						}
						refID := newRefID()
						blockStatus := effCfg.BlockStatus
						if rule.BlockStatus >= 400 && rule.BlockStatus <= 599 {
							blockStatus = rule.BlockStatus
						}
						if blockStatus < 400 || blockStatus > 599 {
							blockStatus = http.StatusForbidden
						}
						writeBlockResponse(w, r, effCfg.BlockMode, blockStatus, refID)
						a.blockedDelta.Add(1)
						a.enqueueEvent(AccessEvent{
							Ts:        nowUnix,
							IP:        clientIPStr,
							Host:      evHost,
							Method:    r.Method,
							Path:      evPath,
							Query:     evQuery,
							Status:    blockStatus,
							LatencyMs: 0,
							UA:        evUA,
							RuleID:    rule.ID,
							Action:    "blocked",
							RefID:     refID,
						})
						return nil
					}
					matchedRuleID = rule.ID
					action = "dry_run_rule"
				} else if rule.Action == "challenge" {
					ruleDiff := clampPowDifficulty(rule.ChallengeDifficulty, powCfg.DefaultDifficulty)
					if !rule.DryRun && !effectiveDryRun {
						needChallenge = true
						if ruleDiff > reqDifficulty {
							reqDifficulty = ruleDiff
						}
						if powCfg.DefaultInteractive {
							reqInteractive = true
						}
						challengeRuleID = rule.ID
					} else {
						dryRunChallenge = true
						matchedRuleID = rule.ID
					}
				} else {
					matchedRuleID = rule.ID
					action = "dry_run_rule"
				}
			}

			if !ruleBypassed && clientIP.IsValid() && state.IsChallenged(clientIP) {
				if !effectiveDryRun {
					needChallenge = true
					decDiff := state.ChallengeDifficultyFor(clientIP)
					if decDiff < minPowDifficulty || decDiff > maxPowDifficulty {
						decDiff = powCfg.DefaultDifficulty
					}
					if decDiff > reqDifficulty {
						reqDifficulty = decDiff
					}
					if powCfg.DefaultInteractive {
						reqInteractive = true
					}
					if challengeRuleID == "" {
						challengeRuleID = "decision_challenge"
					}
				} else {
					dryRunChallenge = true
					if matchedRuleID == "" {
						matchedRuleID = "decision_challenge"
					}
				}
			}

			if !ruleBypassed {
				polMatched, polExempt, polDryRun, polDiff, polInteractive, polID := state.MatchPowPolicy(r, host)
				if polMatched && !polExempt {
					if !polDryRun && !effectiveDryRun {
						needChallenge = true
						if polDiff > reqDifficulty {
							reqDifficulty = polDiff
						}
						if polInteractive {
							reqInteractive = true
						}
						if challengeRuleID == "" {
							challengeRuleID = polID
						}
					} else {
						dryRunChallenge = true
						if matchedRuleID == "" {
							matchedRuleID = polID
						}
					}
				}
				// Evaluate Caddyfile `fairway challenge` whenever central did not actively enforce a policy
				// (including when a central policy matched in dry_run mode).
				if m.Challenge && (!polMatched || polDryRun) {
					if !isPowExemptByLists(r, true, m.getExemptPaths(), nil) {
						cDiff := clampPowDifficulty(m.ChallengeDifficulty, powCfg.DefaultDifficulty)
						if !effectiveDryRun {
							needChallenge = true
							if cDiff > reqDifficulty {
								reqDifficulty = cDiff
							}
							if m.ChallengeInteractive || powCfg.DefaultInteractive {
								reqInteractive = true
							}
							if challengeRuleID == "" {
								challengeRuleID = "caddyfile_challenge"
							}
						} else {
							dryRunChallenge = true
							if matchedRuleID == "" {
								matchedRuleID = "caddyfile_challenge"
							}
						}
					}
				}
			}
		} else if m.Challenge {
			if !isPowExemptByLists(r, true, m.getExemptPaths(), nil) {
				cDiff := clampPowDifficulty(m.ChallengeDifficulty, powCfg.DefaultDifficulty)
				if !effectiveDryRun {
					needChallenge = true
					reqDifficulty = cDiff
					reqInteractive = m.ChallengeInteractive || powCfg.DefaultInteractive
					challengeRuleID = "caddyfile_challenge"
				} else {
					dryRunChallenge = true
					matchedRuleID = "caddyfile_challenge"
				}
			}
		}

		if needChallenge {
			reqDifficulty = clampPowDifficulty(reqDifficulty, powCfg.DefaultDifficulty)
			if !verifyPowCookieWithMode(r, powSecret, host, ua, clientIP, reqDifficulty, reqInteractive, nowUnix) {
				refID := newRefID()
				chal := issuePowChallengeWithMode(powSecret, reqDifficulty, powCfg.ChallengeTTLSec, host, ua, clientIP, nowUnix, reqInteractive)
				statusCode := writePowChallengeResponse(w, r, powCfg, chal, reqDifficulty, reqInteractive, refID)
				a.challengedDelta.Add(1)
				a.enqueueEvent(AccessEvent{
					Ts:        nowUnix,
					IP:        clientIPStr,
					Host:      evHost,
					Method:    r.Method,
					Path:      evPath,
					Query:     evQuery,
					Status:    statusCode,
					LatencyMs: 0,
					UA:        evUA,
					RuleID:    challengeRuleID,
					Action:    "challenge_issued",
					RefID:     refID,
				})
				return nil
			}
		} else if dryRunChallenge && action == "allow" {
			action = "dry_run_challenge"
		}

		// Enforce content_length max-body rules on chunked / streamed H2/H3 bodies (ContentLength < 0).
		if !effectiveDryRun && !ruleBypassed && state != nil && r.ContentLength < 0 && r.Body != nil {
			if maxBytes, hasLimit := state.MaxBodyBytesLimit(r, clientIP, nowUnix); hasLimit {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}
		}
	}

	rec := newStatusRecorder(w)
	start := time.Now()
	err := next.ServeHTTP(rec, r)
	latencyMs := time.Since(start).Milliseconds()

	status := rec.status
	if err != nil && !rec.wroteHeader {
		var herr caddyhttp.HandlerError
		var herrPtr *caddyhttp.HandlerError
		if errors.As(err, &herr) && herr.StatusCode > 0 {
			status = herr.StatusCode
		} else if errors.As(err, &herrPtr) && herrPtr != nil && herrPtr.StatusCode > 0 {
			status = herrPtr.StatusCode
		} else {
			status = http.StatusInternalServerError
		}
	}

	isRoutineAllow := action == "allow" && matchedRuleID == "" && status < 400
	shouldLog := true
	if isRoutineAllow {
		if runtimeCfg != nil && runtimeCfg.ShouldIgnoreLogRequest(r) {
			shouldLog = false
		} else if !effCfg.LogStaticAssets && !hasSuspiciousPathEncoding(r) && isStaticAssetPath(canonicalCleanPath(r)) {
			shouldLog = false
		} else if !shouldSampleAllow(effCfg.AllowLogSampleRate) {
			shouldLog = false
		}
	}
	if shouldLog {
		a.enqueueEvent(AccessEvent{
			Ts:        nowUnix,
			IP:        clientIPStr,
			Host:      evHost,
			Method:    r.Method,
			Path:      evPath,
			Query:     evQuery,
			Status:    status,
			LatencyMs: latencyMs,
			UA:        evUA,
			RuleID:    matchedRuleID,
			Action:    action,
			RefID:     "",
		})
	}
	return err
}

func parseChallengeArgs(d *caddyfile.Dispenser, m *Middleware) error {
	m.Challenge = true
	seenDiff := false
	seenMode := false
	for d.NextArg() {
		arg := strings.ToLower(strings.TrimSpace(d.Val()))
		switch arg {
		case powModeInteractive:
			if seenMode {
				return d.ArgErr()
			}
			m.ChallengeInteractive = true
			seenMode = true
		case powModeAuto:
			if seenMode {
				return d.ArgErr()
			}
			m.ChallengeInteractive = false
			seenMode = true
		default:
			if seenDiff {
				return d.ArgErr()
			}
			diff, err := strconv.Atoi(arg)
			if err != nil || diff < minPowDifficulty || diff > maxPowDifficulty {
				return d.Errf("fairway challenge difficulty must be between %d and %d (or 'auto'/'interactive')", minPowDifficulty, maxPowDifficulty)
			}
			m.ChallengeDifficulty = diff
			seenDiff = true
		}
	}
	return nil
}

// UnmarshalCaddyfile parses `fairway [dry_run|off|challenge [difficulty] [auto|interactive]]` and block subdirectives.
func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			switch strings.ToLower(d.Val()) {
			case "dry_run":
				m.DryRun = true
			case "off":
				m.Disabled = true
			case "challenge":
				if err := parseChallengeArgs(d, m); err != nil {
					return err
				}
			default:
				return d.ArgErr()
			}
		}
		if d.NextArg() {
			return d.ArgErr()
		}
		for nesting := d.Nesting(); d.NextBlock(nesting); {
			switch strings.ToLower(d.Val()) {
			case "dry_run":
				m.DryRun = true
			case "off":
				m.Disabled = true
			case "challenge":
				if err := parseChallengeArgs(d, m); err != nil {
					return err
				}
			case "exempt_path":
				args := d.RemainingArgs()
				if len(args) == 0 {
					return d.ArgErr()
				}
				m.ExemptPaths = append(m.ExemptPaths, args...)
			default:
				return d.Errf("unrecognized fairway subdirective %q", d.Val())
			}
		}
	}
	return nil
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m Middleware
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return &m, nil
}

var (
	_ caddy.Module                = (*App)(nil)
	_ caddy.Provisioner           = (*App)(nil)
	_ caddy.App                   = (*App)(nil)
	_ caddy.CleanerUpper          = (*App)(nil)
	_ caddy.Module                = (*Middleware)(nil)
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
)
