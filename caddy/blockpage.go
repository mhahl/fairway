package fairway

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

func newRefID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "fw-" + hex.EncodeToString(b[:])
}

func writeBlockResponse(w http.ResponseWriter, r *http.Request, mode string, statusCode int, refID string) {
	if statusCode < 400 || statusCode > 599 {
		statusCode = http.StatusForbidden
	}

	// 444 (Nginx-style connection close without response body)
	if statusCode == 444 {
		if h, ok := w.(http.Hijacker); ok {
			if conn, _, err := h.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		w.Header().Set("Connection", "close")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(444)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Fairway-Ref", refID)

	if mode == "custom_status" {
		w.WriteHeader(statusCode)
		return
	}

	if mode == "plain" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(statusCode)
		statusText := http.StatusText(statusCode)
		if statusText == "" {
			statusText = "Blocked"
		}
		_, _ = fmt.Fprintf(w, "%d %s (Reference ID: %s)\n", statusCode, statusText, refID)
		return
	}

	if mode == "html" && acceptsHTML(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(statusCode)
		_, _ = fmt.Fprintf(w, blockHTMLTemplate, statusCode, refID)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "forbidden",
		"ref":   refID,
	})
}

func acceptsHTML(accept string) bool {
	if accept == "" {
		return false
	}
	lower := strings.ToLower(accept)
	htmlIdx := strings.Index(lower, "text/html")
	if htmlIdx == -1 {
		return false
	}
	jsonIdx := strings.Index(lower, "application/json")
	if jsonIdx == -1 {
		return true
	}
	return htmlIdx < jsonIdx
}

const blockHTMLTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access Denied</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#0b0f19; color:#e2e8f0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; }
  .card { max-width:440px; padding:2rem; background:#151d30; border:1px solid rgba(226,232,240,0.12); border-radius:12px; text-align:center; }
  .badge { display:inline-block; padding:4px 10px; border-radius:9999px; background:rgba(244,63,94,0.15); color:#f43f5e; border:1px solid rgba(244,63,94,0.3); font-size:12px; font-weight:600; letter-spacing:0.05em; text-transform:uppercase; }
  h1 { margin:1rem 0 0.5rem; font-size:1.35rem; font-weight:600; }
  p { margin:0 0 1.25rem; color:#94a3b8; font-size:0.925rem; line-height:1.5; }
  .ref { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.85rem; padding:6px 12px; border-radius:8px; background:#0b0f19; border:1px solid rgba(226,232,240,0.1); color:#cbd5e1; }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">HTTP %d</span>
    <h1>Request Blocked</h1>
    <p>This request was blocked by the edge security perimeter.</p>
    <div class="ref">Reference ID: %s</div>
  </div>
</body>
</html>
`
