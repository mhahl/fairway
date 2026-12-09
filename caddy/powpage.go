package fairway

import (
	_ "embed"
	"encoding/json"
	"html"
	"net/http"
	"strings"
)

//go:embed powpage.html
var powChallengeHTMLTemplate string

//go:embed powpage.css
var powChallengeCSS string

type powClientConfig struct {
	Challenge   string `json:"challenge"`
	Difficulty  int    `json:"difficulty"`
	Interactive bool   `json:"interactive,omitempty"`
	VerifyURL   string `json:"verify_url"`
	Redir       string `json:"redir"`
	RefID       string `json:"ref"`
}

// writePowChallengeResponse writes either the 200 OK HTML PoW interstitial (for browser GETs)
// or a strict 429 Too Many Requests JSON denial (without exposing the raw challenge token).
// Returns the HTTP status code written.
func writePowChallengeResponse(
	w http.ResponseWriter,
	r *http.Request,
	cfg CompiledPowConfig,
	challenge string,
	difficulty int,
	interactive bool,
	refID string,
) int {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("X-Fairway-Ref", refID)
	w.Header().Set("X-Fairway-Challenge", "pow")

	if r.Method == http.MethodGet && acceptsHTML(r.Header.Get("Accept")) {
		redir := r.URL.RequestURI()
		if redir == "" {
			redir = "/"
		}
		safeRedir := sanitizeRedirectTarget(redir)

		clientCfgBytes, _ := json.Marshal(powClientConfig{
			Challenge:   challenge,
			Difficulty:  difficulty,
			Interactive: interactive,
			VerifyURL:   powVerifyPath,
			Redir:       safeRedir,
			RefID:       refID,
		})

		title := html.EscapeString(cfg.PageTitle)
		subtitle := html.EscapeString(cfg.PageSubtitle)
		escapedRef := html.EscapeString(refID)
		hostLabel := html.EscapeString(normalizeHost(r.Host))

		interactClass := "hidden"
		progressClass := ""
		initialStatus := "Checking your browser\u2026"
		if interactive {
			interactClass = ""
			progressClass = "hidden"
		}

		replacer := strings.NewReplacer(
			"__FW_TITLE__", title,
			"__FW_SUBTITLE__", subtitle,
			"__FW_CSS__", powChallengeCSS,
			"__FW_HOST__", hostLabel,
			"__FW_REF__", escapedRef,
			"__FW_INTERACT_CLASS__", interactClass,
			"__FW_PROGRESS_CLASS__", progressClass,
			"__FW_INITIAL_STATUS__", initialStatus,
			"__FW_CFG_JSON__", string(clientCfgBytes),
		)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; worker-src blob:; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = replacer.WriteString(w, powChallengeHTMLTemplate)
		return http.StatusTooManyRequests
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "challenge_required",
		"ref":   refID,
	})
	return http.StatusTooManyRequests
}
