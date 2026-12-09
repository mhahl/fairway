package fairway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxNodeConfigBytes int64 = 1 * 1024 * 1024

// NodeConfigSettings mirrors the effective config object returned by GET /api/v1/nodes/me/config.
type NodeConfigSettings struct {
	DryRun             *bool    `json:"dry_run,omitempty"`
	BlockMode          *string  `json:"block_mode,omitempty"`
	BlockStatus        *int     `json:"block_status,omitempty"`
	LogStaticAssets    *bool    `json:"log_static_assets,omitempty"`
	AllowLogSampleRate *float64 `json:"allow_log_sample_rate,omitempty"`
	SyncIntervalSec    *int     `json:"sync_interval_sec,omitempty"`
	FlushIntervalSec   *int     `json:"flush_interval_sec,omitempty"`
	EventBatchMax      *int     `json:"event_batch_max,omitempty"`
	BypassPaths        []string `json:"bypass_paths,omitempty"`
	IgnoreLogPaths     []string `json:"ignore_log_paths,omitempty"`
	BypassHosts        []string `json:"bypass_hosts,omitempty"`
}

// NodeConfigPayload is the wire envelope returned by GET /api/v1/nodes/me/config.
type NodeConfigPayload struct {
	ConfigETag string             `json:"config_etag"`
	Config     NodeConfigSettings `json:"config"`
}

type nodePathMatcher struct {
	pattern  string
	isPrefix bool // true when pattern ends with "/*" and has no other '*'
	prefix   string
	hasWild  bool
}

type nodeHostMatcher struct {
	exact  string
	suffix string // ".example.com" for "*.example.com"
}

// RuntimeNodeConfig is an immutable, lock-free compiled node configuration snapshot.
type RuntimeNodeConfig struct {
	ETag           string
	Settings       NodeConfigSettings
	bypassPaths    []nodePathMatcher
	ignoreLogPaths []nodePathMatcher
	bypassHosts    []nodeHostMatcher
}

// EffectiveConfig holds the resolved runtime parameters for a Caddy node.
type EffectiveConfig struct {
	DryRun             bool
	BlockMode          string
	BlockStatus        int
	LogStaticAssets    bool
	AllowLogSampleRate float64
	SyncInterval       time.Duration
	FlushInterval      time.Duration
	EventBatchMax      int
}

func compileNodePathMatchers(patterns []string) []nodePathMatcher {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]nodePathMatcher, 0, len(patterns))
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		m := nodePathMatcher{pattern: p}
		if strings.HasSuffix(p, "/*") && !strings.Contains(p[:len(p)-2], "*") {
			m.isPrefix = true
			m.prefix = p[:len(p)-1] // keep trailing slash e.g. "/api/internal/"
		} else if strings.Contains(p, "*") {
			m.hasWild = true
		}
		out = append(out, m)
	}
	return out
}

func compileNodeHostMatchers(hosts []string) []nodeHostMatcher {
	if len(hosts) == 0 {
		return nil
	}
	out := make([]nodeHostMatcher, 0, len(hosts))
	for _, raw := range hosts {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "*.") && len(h) > 2 {
			out = append(out, nodeHostMatcher{suffix: h[1:]}) // ".example.com"
		} else {
			out = append(out, nodeHostMatcher{exact: h})
		}
	}
	return out
}

// BuildRuntimeNodeConfig compiles a NodeConfigPayload for lock-free hot-path evaluation.
func BuildRuntimeNodeConfig(payload NodeConfigPayload) *RuntimeNodeConfig {
	return &RuntimeNodeConfig{
		ETag:           strings.Trim(strings.TrimSpace(payload.ConfigETag), `"`),
		Settings:       payload.Config,
		bypassPaths:    compileNodePathMatchers(payload.Config.BypassPaths),
		ignoreLogPaths: compileNodePathMatchers(payload.Config.IgnoreLogPaths),
		bypassHosts:    compileNodeHostMatchers(payload.Config.BypassHosts),
	}
}

func matchNodePathList(matchers []nodePathMatcher, reqPath string) bool {
	if len(matchers) == 0 {
		return false
	}
	for i := range matchers {
		m := &matchers[i]
		if m.isPrefix {
			// Match "/api/internal/..." or exact "/api/internal"
			if strings.HasPrefix(reqPath, m.prefix) || (len(reqPath) == len(m.prefix)-1 && reqPath == m.prefix[:len(m.prefix)-1]) {
				return true
			}
		} else if m.hasWild {
			if matchWildcard(m.pattern, reqPath) {
				return true
			}
		} else if reqPath == m.pattern {
			return true
		}
	}
	return false
}

// matchWildcard performs zero-allocation '*' glob matching.
func matchWildcard(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func matchNodeHostList(matchers []nodeHostMatcher, host string) bool {
	if len(matchers) == 0 || host == "" {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	for i := range matchers {
		m := &matchers[i]
		if m.exact != "" && h == m.exact {
			return true
		}
		if m.suffix != "" && len(h) > len(m.suffix) && strings.HasSuffix(h, m.suffix) {
			return true
		}
	}
	return false
}

func isSuspiciousRawPath(p string) bool {
	if p == "" {
		return false
	}
	return strings.ContainsAny(p, "%\\\x00;") || strings.Contains(p, "..") || strings.Contains(p, "//")
}

// ShouldBypass returns true if this host or path should skip both Fairway enforcement and access logging.
// Suspicious paths (traversal, encoding, null bytes, duplicate slashes, semicolon params) are never bypassed by path rules.
func (rc *RuntimeNodeConfig) ShouldBypass(host, reqPath string) bool {
	if rc == nil {
		return false
	}
	if matchNodeHostList(rc.bypassHosts, host) {
		return true
	}
	if isSuspiciousRawPath(reqPath) {
		return false
	}
	return matchNodePathList(rc.bypassPaths, cleanURLPath(reqPath))
}

// ShouldBypassRequest evaluates host and path bypasses against the full HTTP request,
// checking both RawPath and Path for traversal/encoding evasion.
func (rc *RuntimeNodeConfig) ShouldBypassRequest(host string, r *http.Request) bool {
	if rc == nil {
		return false
	}
	if matchNodeHostList(rc.bypassHosts, host) {
		return true
	}
	if r == nil || r.URL == nil || hasSuspiciousPathEncoding(r) {
		return false
	}
	return matchNodePathList(rc.bypassPaths, canonicalCleanPath(r))
}

// ShouldIgnoreLog returns true if routine allow logs for this path should be suppressed.
// Suspicious paths are never suppressed from access logs.
func (rc *RuntimeNodeConfig) ShouldIgnoreLog(reqPath string) bool {
	if rc == nil || isSuspiciousRawPath(reqPath) {
		return false
	}
	return matchNodePathList(rc.ignoreLogPaths, cleanURLPath(reqPath))
}

// ShouldIgnoreLogRequest evaluates log suppression against the full HTTP request.
func (rc *RuntimeNodeConfig) ShouldIgnoreLogRequest(r *http.Request) bool {
	if rc == nil || r == nil || r.URL == nil || hasSuspiciousPathEncoding(r) {
		return false
	}
	return matchNodePathList(rc.ignoreLogPaths, canonicalCleanPath(r))
}

func (a *App) effectiveConfig() EffectiveConfig {
	eff := EffectiveConfig{
		DryRun:             a.cfg.DryRun,
		BlockMode:          a.cfg.BlockMode,
		BlockStatus:        a.cfg.BlockStatus,
		LogStaticAssets:    a.cfg.LogStaticAssets,
		AllowLogSampleRate: 1.0,
		SyncInterval:       a.cfg.SyncInterval,
		FlushInterval:      a.cfg.FlushInterval,
		EventBatchMax:      eventBatchMax,
	}
	if eff.BlockMode == "" {
		eff.BlockMode = "html"
	}
	if eff.BlockStatus < 400 || eff.BlockStatus > 599 {
		eff.BlockStatus = http.StatusForbidden
	}
	if eff.SyncInterval <= 0 {
		eff.SyncInterval = 15 * time.Second
	}
	if eff.FlushInterval <= 0 {
		eff.FlushInterval = 5 * time.Second
	}

	rc := a.runtimeCfg.Load()
	if rc == nil {
		return eff
	}
	s := rc.Settings
	if s.DryRun != nil {
		eff.DryRun = *s.DryRun
	}
	if s.BlockMode != nil {
		switch strings.ToLower(strings.TrimSpace(*s.BlockMode)) {
		case "html", "plain", "custom_status":
			eff.BlockMode = strings.ToLower(strings.TrimSpace(*s.BlockMode))
		}
	}
	if s.BlockStatus != nil && *s.BlockStatus >= 400 && *s.BlockStatus <= 599 {
		eff.BlockStatus = *s.BlockStatus
	}
	if s.LogStaticAssets != nil {
		eff.LogStaticAssets = *s.LogStaticAssets
	}
	if s.AllowLogSampleRate != nil {
		r := *s.AllowLogSampleRate
		if r < 0 {
			r = 0
		} else if r > 1 {
			r = 1
		}
		eff.AllowLogSampleRate = r
	}
	if s.SyncIntervalSec != nil && *s.SyncIntervalSec >= 5 && *s.SyncIntervalSec <= 300 {
		eff.SyncInterval = time.Duration(*s.SyncIntervalSec) * time.Second
	}
	if s.FlushIntervalSec != nil && *s.FlushIntervalSec >= 1 && *s.FlushIntervalSec <= 60 {
		eff.FlushInterval = time.Duration(*s.FlushIntervalSec) * time.Second
	}
	if s.EventBatchMax != nil && *s.EventBatchMax >= 50 && *s.EventBatchMax <= 1000 {
		eff.EventBatchMax = *s.EventBatchMax
	}
	return eff
}

func shouldSampleAllow(rate float64) bool {
	if rate >= 1.0 {
		return true
	}
	if rate <= 0.0 {
		return false
	}
	return rand.Float64() < rate
}

func cachedNodeConfigPath(dataDir string) string {
	return filepath.Join(dataDir, "fairway", "node_config.json")
}

func (a *App) loadCachedNodeConfig() bool {
	if a.dataDir == "" {
		return false
	}
	raw, err := os.ReadFile(cachedNodeConfigPath(a.dataDir))
	if err != nil {
		return false
	}
	var payload NodeConfigPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		if a.logger != nil {
			a.logger.Warn(fmt.Sprintf("ignoring corrupt cached fairway node config: %v", err))
		}
		return false
	}
	a.runtimeCfg.Store(BuildRuntimeNodeConfig(payload))
	return true
}

func saveNodeConfigAtomic(dataDir string, rawJSON []byte) error {
	if dataDir == "" || len(rawJSON) == 0 {
		return nil
	}
	p := cachedNodeConfigPath(dataDir)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "node_config-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(rawJSON); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (a *App) fetchNodeConfig(ctx context.Context) error {
	creds := a.getCredentials()
	if creds == nil || creds.APIKey == "" {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, a.cfg.CentralURL+"/api/v1/nodes/me/config", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+creds.APIKey)
	if cur := a.runtimeCfg.Load(); cur != nil && cur.ETag != "" {
		req.Header.Set("If-None-Match", `"`+cur.ETag+`"`)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("unexpected node config HTTP %d", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNodeConfigBytes+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > maxNodeConfigBytes {
		return fmt.Errorf("node config payload exceeds limit")
	}

	var payload NodeConfigPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("decode node config: %w", err)
	}
	if payload.ConfigETag == "" {
		payload.ConfigETag = strings.Trim(strings.TrimSpace(resp.Header.Get("X-Fairway-Config-ETag")), `"`)
	}
	a.runtimeCfg.Store(BuildRuntimeNodeConfig(payload))
	if err := saveNodeConfigAtomic(a.dataDir, raw); err != nil && a.logger != nil {
		a.logger.Warn(fmt.Sprintf("failed to persist cached fairway node config: %v", err))
	}
	return nil
}
