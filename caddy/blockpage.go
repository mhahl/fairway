package fairway

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
)

//go:embed blockpage.html
var blockHTMLTemplate string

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

	statusText := http.StatusText(statusCode)
	if statusText == "" {
		statusText = "Blocked"
	}

	if mode == "plain" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(statusCode)
		_, _ = fmt.Fprintf(w, "%d %s (Reference ID: %s)\n", statusCode, statusText, refID)
		return
	}

	if mode == "html" && acceptsHTML(r.Header.Get("Accept")) {
		hostLabel := html.EscapeString(normalizeHost(r.Host))
		if hostLabel == "" {
			hostLabel = "Edge Perimeter"
		}
		escapedStatusText := html.EscapeString(statusText)
		escapedRef := html.EscapeString(refID)

		replacer := strings.NewReplacer(
			"__FW_CSS__", powChallengeCSS,
			"__FW_STATUS__", strconv.Itoa(statusCode),
			"__FW_STATUS_TEXT__", escapedStatusText,
			"__FW_HOST__", hostLabel,
			"__FW_REF__", escapedRef,
		)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(statusCode)
		_, _ = replacer.WriteString(w, blockHTMLTemplate)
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
