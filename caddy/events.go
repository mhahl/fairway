package fairway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

var staticAssetExts = map[string]struct{}{
	".css":   {},
	".js":    {},
	".mjs":   {},
	".map":   {},
	".png":   {},
	".jpg":   {},
	".jpeg":  {},
	".gif":   {},
	".webp":  {},
	".avif":  {},
	".svg":   {},
	".ico":   {},
	".woff":  {},
	".woff2": {},
	".ttf":   {},
	".eot":   {},
	".otf":   {},
	".mp4":   {},
	".webm":  {},
	".mp3":   {},
}

func isStaticAssetPath(p string) bool {
	ext := path.Ext(p)
	if ext == "" {
		return false
	}
	_, ok := staticAssetExts[strings.ToLower(ext)]
	return ok
}

const (
	eventQueueCapacity = 8192
	eventBatchMax      = 250

	maxEventHostLen  = 255
	maxEventPathLen  = 2048
	maxEventQueryLen = 2048
	maxEventUALen    = 512
)

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	minCut := maxBytes - (utf8.UTFMax - 1)
	if minCut < 0 {
		minCut = 0
	}
	for cut > minCut && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if !utf8.RuneStart(s[cut]) {
		return s[:maxBytes]
	}
	return s[:cut]
}

// AccessEvent matches the POST /api/v1/events schema.
type AccessEvent struct {
	Ts        int64  `json:"ts"`
	IP        string `json:"ip"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Query     string `json:"query"`
	Status    int    `json:"status"`
	LatencyMs int64  `json:"latency_ms"`
	UA        string `json:"ua"`
	RuleID    string `json:"rule_id"`
	Action    string `json:"action"`
	RefID     string `json:"ref_id"`
}

// statusRecorder captures the HTTP response status code without buffering the response body.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func newStatusRecorder(w http.ResponseWriter) *statusRecorder {
	return &statusRecorder{
		ResponseWriter: w,
		status:         http.StatusOK,
	}
}

func (r *statusRecorder) WriteHeader(code int) {
	// Do not lock in informational 1xx headers (e.g. 103 Early Hints) as the final status.
	isInformational := code >= 100 && code < 200 && code != http.StatusSwitchingProtocols
	if !isInformational && !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := r.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("underlying ResponseWriter does not implement http.Hijacker")
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (a *App) enqueueEvent(ev AccessEvent) {
	ev.Host = truncateString(ev.Host, maxEventHostLen)
	ev.Path = truncateString(ev.Path, maxEventPathLen)
	ev.Query = truncateString(ev.Query, maxEventQueryLen)
	ev.UA = truncateString(ev.UA, maxEventUALen)
	select {
	case a.eventsCh <- ev:
	default:
		a.droppedEvents.Add(1)
	}
}

func (a *App) runFlusher(ctx context.Context) {
	interval := a.cfg.FlushInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	batch := make([]AccessEvent, 0, eventBatchMax)
	flush := func(flushCtx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := a.postEvents(flushCtx, batch); err != nil {
			if a.logger != nil {
				a.logger.Debug(fmt.Sprintf("fairway events flush failed (dropped=%d): %v", a.droppedEvents.Load(), err))
			}
		}
		clear(batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Drain all remaining queued events in batches on shutdown with a short timeout.
			drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			drained := 0
			for drained < eventQueueCapacity {
				select {
				case ev := <-a.eventsCh:
					drained++
					batch = append(batch, ev)
					if len(batch) >= eventBatchMax {
						flush(drainCtx)
					}
				default:
					flush(drainCtx)
					return
				}
			}
			flush(drainCtx)
			return
		case ev := <-a.eventsCh:
			batch = append(batch, ev)
			if len(batch) >= eventBatchMax {
				flush(ctx)
			}
		case <-ticker.C:
			flush(ctx)
		}
	}
}

func (a *App) postEvents(ctx context.Context, batch []AccessEvent) (err error) {
	if a.nodeBlocked.Load() {
		return nil
	}
	creds := a.getCredentials()
	if creds == nil || creds.APIKey == "" {
		return nil
	}
	defer func() {
		if err != nil {
			a.droppedEvents.Add(int64(len(batch)))
		}
	}()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err = json.NewEncoder(gz).Encode(map[string]any{"events": batch}); err != nil {
		_ = gz.Close()
		return err
	}
	if err = gz.Close(); err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, a.cfg.CentralURL+"/api/v1/events", &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+creds.APIKey)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Content-Type", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusUnauthorized {
		a.clearCredentialsIfMatching(creds.APIKey)
		return fmt.Errorf("events unauthorized (401)")
	}
	if resp.StatusCode == http.StatusForbidden {
		a.nodeBlocked.Store(true)
		return fmt.Errorf("events forbidden (403)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("events unexpected status %d", resp.StatusCode)
	}
	return nil
}
