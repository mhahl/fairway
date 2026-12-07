package fairway

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxEnrollBackoff  = 5 * time.Minute
	forbiddenPollWait = 60 * time.Second
)

var maxSyncPayloadBytes int64 = 64 * 1024 * 1024

func cachedStatePath(dataDir string) string {
	return filepath.Join(dataDir, "fairway", "state.json.gz")
}

func (a *App) loadCachedState() bool {
	if a.dataDir == "" {
		return false
	}
	raw, err := os.ReadFile(cachedStatePath(a.dataDir))
	if err != nil {
		return false
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		if a.logger != nil {
			a.logger.Warn(fmt.Sprintf("ignoring unreadable cached fairway state: %v", err))
		}
		return false
	}
	defer gz.Close()

	jsonBytes, err := io.ReadAll(io.LimitReader(gz, maxSyncPayloadBytes+1))
	if err != nil || int64(len(jsonBytes)) > maxSyncPayloadBytes {
		if a.logger != nil {
			a.logger.Warn("ignoring oversized or unreadable cached fairway state")
		}
		return false
	}

	var payload SyncPayload
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		if a.logger != nil {
			a.logger.Warn(fmt.Sprintf("ignoring corrupt cached fairway state: %v", err))
		}
		return false
	}

	nextState := BuildMatcherStateWithLogger(payload, a.logger)
	a.state.Store(nextState)
	return true
}

func saveCachedStateAtomic(dataDir string, gzipBytes []byte) error {
	if dataDir == "" || len(gzipBytes) == 0 {
		return nil
	}
	p := cachedStatePath(dataDir)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "state-*.json.gz.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(gzipBytes); err != nil {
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

func (a *App) runSyncLoop(ctx context.Context) {
	if a.state.Load() == nil {
		a.loadCachedState()
	}
	if a.runtimeCfg.Load() == nil {
		a.loadCachedNodeConfig()
	}
	if a.cfg.CentralURL == "" {
		if a.logger != nil {
			a.logger.Warn("fairway running without FAIRWAY_URL; fail-open mode active")
		}
		return
	}

	if creds, ok := loadMatchingCredentials(a.dataDir, a.cfg.CentralURL, a.cfg.NodeName); ok {
		a.setCredentials(creds)
	}

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}

		creds := a.getCredentials()
		if creds == nil || creds.APIKey == "" {
			if a.cfg.EnrollToken == "" {
				if a.logger != nil {
					a.logger.Warn("fairway missing credentials and FAIRWAY_ENROLL_TOKEN; retrying later")
				}
				if !sleepContext(ctx, 30*time.Second) {
					return
				}
				continue
			}

			newCreds, status, err := enrollOnce(ctx, a.httpClient, a.cfg, a.caddyVersion)
			if err != nil {
				if a.logger != nil {
					a.logger.Warn(fmt.Sprintf("fairway enrollment failed (fail-open, retry in %s): %v", backoff, err))
				}
				if !sleepContext(ctx, backoff) {
					return
				}
				backoff *= 2
				if backoff > maxEnrollBackoff {
					backoff = maxEnrollBackoff
				}
				continue
			}

			backoff = time.Second
			if err := saveCredentialsAtomic(a.dataDir, newCreds); err != nil && a.logger != nil {
				a.logger.Warn(fmt.Sprintf("failed to persist fairway credentials: %v", err))
			}
			a.setCredentials(newCreds)
			a.nodeBlocked.Store(status != "active")
			if status != "active" && a.logger != nil {
				a.logger.Warn(fmt.Sprintf("fairway node enrolled with status %q; waiting for admin approval", status))
			}
		}

		syncStatus, err := a.syncOnce(ctx)
		if err != nil {
			if a.logger != nil {
				a.logger.Warn(fmt.Sprintf("fairway sync error (fail-open): %v", err))
			}
		}
		wait := a.effectiveConfig().SyncInterval
		if wait <= 0 {
			wait = 15 * time.Second
		}
		switch syncStatus {
		case http.StatusUnauthorized:
			wait = time.Second
		case http.StatusForbidden:
			wait = forbiddenPollWait
		}

		if !sleepContext(ctx, wait) {
			return
		}
	}
}

func (a *App) syncOnce(ctx context.Context) (int, error) {
	creds := a.getCredentials()
	if creds == nil || creds.APIKey == "" {
		return http.StatusUnauthorized, errors.New("no node credentials")
	}

	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, a.cfg.CentralURL+"/api/v1/sync", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+creds.APIKey)
	req.Header.Set("Accept-Encoding", "gzip")

	curState := a.state.Load()
	if curState != nil && curState.ETag != "" {
		req.Header.Set("If-None-Match", `"`+curState.ETag+`"`)
		req.Header.Set("X-Fairway-ETag", curState.ETag)
	}
	curCfg := a.runtimeCfg.Load()
	curCfgETag := ""
	if curCfg != nil && curCfg.ETag != "" {
		curCfgETag = curCfg.ETag
		req.Header.Set("X-Fairway-Config-ETag", curCfgETag)
	}

	blockedDelta := a.blockedDelta.Swap(0)
	challengedDelta := a.challengedDelta.Swap(0)
	requestsDelta := a.requestsDelta.Swap(0)
	droppedDelta := a.droppedEvents.Swap(0)
	restoreDeltas := func() {
		if blockedDelta > 0 {
			a.blockedDelta.Add(blockedDelta)
		}
		if challengedDelta > 0 {
			a.challengedDelta.Add(challengedDelta)
		}
		if requestsDelta > 0 {
			a.requestsDelta.Add(requestsDelta)
		}
		if droppedDelta > 0 {
			a.droppedEvents.Add(droppedDelta)
		}
	}
	if blockedDelta > 0 {
		req.Header.Set("X-Fairway-Blocked-Delta", fmt.Sprintf("%d", blockedDelta))
	}
	if challengedDelta > 0 {
		req.Header.Set("X-Fairway-Challenged-Delta", fmt.Sprintf("%d", challengedDelta))
	}
	if requestsDelta > 0 {
		req.Header.Set("X-Fairway-Requests-Delta", fmt.Sprintf("%d", requestsDelta))
	}
	if droppedDelta > 0 {
		req.Header.Set("X-Fairway-Dropped-Events", fmt.Sprintf("%d", droppedDelta))
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		restoreDeltas()
		return 0, err
	}
	defer resp.Body.Close()

	maybeFetchConfig := func(remoteCfgETag string) {
		clean := strings.Trim(strings.TrimSpace(remoteCfgETag), `"`)
		if clean != "" && clean != curCfgETag {
			if cerr := a.fetchNodeConfig(ctx); cerr != nil && a.logger != nil {
				a.logger.Warn(fmt.Sprintf("fairway node config sync error: %v", cerr))
			}
		}
	}

	if resp.StatusCode == http.StatusNotModified {
		a.nodeBlocked.Store(false)
		maybeFetchConfig(resp.Header.Get("X-Fairway-Config-ETag"))
		return http.StatusNotModified, nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		restoreDeltas()
		a.clearCredentialsIfMatching(creds.APIKey)
		return http.StatusUnauthorized, errors.New("node API key rejected (401); will re-enroll")
	}
	if resp.StatusCode == http.StatusForbidden {
		restoreDeltas()
		a.nodeBlocked.Store(true)
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return http.StatusForbidden, fmt.Errorf("node pending or revoked (403): %s", strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		restoreDeltas()
		return resp.StatusCode, fmt.Errorf("unexpected sync HTTP %d", resp.StatusCode)
	}

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncPayloadBytes+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read sync payload: %w", err)
	}
	if int64(len(rawBody)) > maxSyncPayloadBytes {
		return resp.StatusCode, fmt.Errorf("sync payload exceeds maximum size of %d bytes", maxSyncPayloadBytes)
	}

	isGzip := strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
	jsonBytes := rawBody
	if isGzip {
		gz, err := gzip.NewReader(bytes.NewReader(rawBody))
		if err != nil {
			return resp.StatusCode, fmt.Errorf("gzip reader: %w", err)
		}
		defer gz.Close()
		jsonBytes, err = io.ReadAll(io.LimitReader(gz, maxSyncPayloadBytes+1))
		if err != nil {
			return resp.StatusCode, fmt.Errorf("decompress sync payload: %w", err)
		}
		if int64(len(jsonBytes)) > maxSyncPayloadBytes {
			return resp.StatusCode, fmt.Errorf("decompressed sync payload exceeds maximum size of %d bytes", maxSyncPayloadBytes)
		}
	}

	var payload SyncPayload
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		return resp.StatusCode, fmt.Errorf("decode sync payload: %w", err)
	}

	nextState := BuildMatcherStateWithLogger(payload, a.logger)
	a.state.Store(nextState)
	a.nodeBlocked.Store(false)

	// Persist gzipped snapshot atomically for fail-open protection across restarts.
	gzipToSave := rawBody
	if !isGzip {
		var buf bytes.Buffer
		gzw := gzip.NewWriter(&buf)
		if _, werr := gzw.Write(rawBody); werr == nil && gzw.Close() == nil {
			gzipToSave = buf.Bytes()
		} else {
			gzipToSave = nil
		}
	}
	if err := saveCachedStateAtomic(a.dataDir, gzipToSave); err != nil && a.logger != nil {
		a.logger.Warn(fmt.Sprintf("failed to persist cached fairway state: %v", err))
	}

	maybeFetchConfig(resp.Header.Get("X-Fairway-Config-ETag"))

	return http.StatusOK, nil
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
