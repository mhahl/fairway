package sarissa

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	maxEnrollBackoff  = 5 * time.Minute
	forbiddenPollWait = 60 * time.Second
)

func (a *App) runSyncLoop(ctx context.Context) {
	if a.cfg.CentralURL == "" {
		if a.logger != nil {
			a.logger.Warn("sarissa running without SARISSA_URL; fail-open mode active")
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
					a.logger.Warn("sarissa missing credentials and SARISSA_ENROLL_TOKEN; retrying later")
				}
				if !sleepContext(ctx, 30*time.Second) {
					return
				}
				continue
			}

			newCreds, status, err := enrollOnce(ctx, a.httpClient, a.cfg, a.caddyVersion)
			if err != nil {
				if a.logger != nil {
					a.logger.Warn(fmt.Sprintf("sarissa enrollment failed (fail-open, retry in %s): %v", backoff, err))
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
				a.logger.Warn(fmt.Sprintf("failed to persist sarissa credentials: %v", err))
			}
			a.setCredentials(newCreds)
			if status != "active" && a.logger != nil {
				a.logger.Warn(fmt.Sprintf("sarissa node enrolled with status %q; waiting for admin approval", status))
			}
		}

		wait := a.cfg.SyncInterval
		if wait <= 0 {
			wait = 15 * time.Second
		}

		syncStatus, err := a.syncOnce(ctx)
		if err != nil {
			if a.logger != nil {
				a.logger.Warn(fmt.Sprintf("sarissa sync error (fail-open): %v", err))
			}
		}
		switch syncStatus {
		case http.StatusUnauthorized:
			a.clearCredentials()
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

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
	}

	blockedDelta := a.blockedDelta.Swap(0)
	requestsDelta := a.requestsDelta.Swap(0)
	if blockedDelta > 0 {
		req.Header.Set("X-Sarissa-Blocked-Delta", fmt.Sprintf("%d", blockedDelta))
	}
	if requestsDelta > 0 {
		req.Header.Set("X-Sarissa-Requests-Delta", fmt.Sprintf("%d", requestsDelta))
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		// Restore unsent heartbeat deltas on transport failure
		if blockedDelta > 0 {
			a.blockedDelta.Add(blockedDelta)
		}
		if requestsDelta > 0 {
			a.requestsDelta.Add(requestsDelta)
		}
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return http.StatusNotModified, nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return http.StatusUnauthorized, errors.New("node API key rejected (401); will re-enroll")
	}
	if resp.StatusCode == http.StatusForbidden {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return http.StatusForbidden, fmt.Errorf("node pending or revoked (403): %s", strings.TrimSpace(string(body)))
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("unexpected sync HTTP %d", resp.StatusCode)
	}

	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return resp.StatusCode, fmt.Errorf("gzip reader: %w", err)
		}
		defer gz.Close()
		reader = gz
	}

	var payload SyncPayload
	if err := json.NewDecoder(io.LimitReader(reader, 64*1024*1024)).Decode(&payload); err != nil {
		return resp.StatusCode, fmt.Errorf("decode sync payload: %w", err)
	}

	nextState := BuildMatcherState(payload)
	a.state.Store(nextState)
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
