package fairway

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
)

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

		interactDisplay := "none"
		progressDisplay := "block"
		initialStatus := "Verifying&hellip;"
		if interactive {
			interactDisplay = "block"
			progressDisplay = "none"
			initialStatus = "Click to begin verification"
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; worker-src blob:; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(
			w,
			powChallengeHTMLTemplate,
			title,
			title,
			subtitle,
			interactDisplay,
			progressDisplay,
			initialStatus,
			escapedRef,
			string(clientCfgBytes),
		)
		return http.StatusOK
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "challenge_required",
		"ref":   refID,
	})
	return http.StatusTooManyRequests
}

const powChallengeHTMLTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>%s</title>
<style>
  :root {
    --bg: #0b0e14;
    --text: #e6edf3;
    --muted: #8b949e;
    --border: rgba(255, 255, 255, 0.12);
    --track: rgba(255, 255, 255, 0.10);
    --accent: #e6edf3;
    --ok: #34d399;
    --err: #fb7185;
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #ffffff;
      --text: #111827;
      --muted: #6b7280;
      --border: rgba(17, 24, 39, 0.12);
      --track: rgba(17, 24, 39, 0.10);
      --accent: #111827;
      --ok: #059669;
      --err: #e11d48;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 1.5rem;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap {
    width: 100%%;
    max-width: 340px;
    text-align: center;
  }
  h1 {
    margin: 0 0 0.4rem;
    font-size: 1.125rem;
    font-weight: 600;
    letter-spacing: -0.015em;
  }
  .sub {
    margin: 0 0 1.5rem;
    color: var(--muted);
    font-size: 0.875rem;
    line-height: 1.5;
  }
  .track {
    width: 100%%;
    height: 3px;
    border-radius: 9999px;
    background: var(--track);
    overflow: hidden;
    margin-bottom: 0.85rem;
  }
  .bar {
    width: 36%%;
    height: 100%%;
    border-radius: 9999px;
    background: var(--accent);
    animation: fw-slide 1.15s ease-in-out infinite;
    transition: width 0.2s ease, background-color 0.2s ease;
  }
  .bar.done { animation: none; width: 100%%; background: var(--ok); }
  .bar.err { animation: none; width: 100%%; background: var(--err); }
  @keyframes fw-slide {
    0%% { transform: translateX(-110%%); }
    100%% { transform: translateX(310%%); }
  }
  .status {
    font-size: 0.8125rem;
    color: var(--muted);
    min-height: 1.25rem;
  }
  .status.err { color: var(--err); }
  .interact { margin-bottom: 0.85rem; }
  .verify-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.65rem;
    width: 100%%;
    padding: 0.75rem 1rem;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--track);
    color: var(--text);
    font-size: 0.875rem;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 0.15s ease, border-color 0.15s ease;
  }
  .verify-btn:hover { border-color: var(--accent); }
  .verify-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  .verify-btn:disabled { opacity: 0.6; cursor: default; }
  .chk-box {
    width: 18px;
    height: 18px;
    border-radius: 4px;
    border: 1.5px solid var(--muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .actions { margin-top: 1rem; display: none; }
  .btn {
    padding: 6px 14px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    font-size: 0.8125rem;
    font-weight: 500;
    cursor: pointer;
  }
  .btn:hover { background: var(--track); }
  .noscript-msg {
    margin: 0.5rem 0 0;
    color: var(--err);
    font-size: 0.85rem;
    line-height: 1.5;
  }
  .footer {
    margin-top: 2rem;
    font-size: 0.72rem;
    color: var(--muted);
    opacity: 0.65;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  }
</style>
</head>
<body>
  <main class="wrap">
    <h1>%s</h1>
    <p class="sub">%s</p>
    <div id="fw-js-box">
      <div id="fw-interact" class="interact" style="display:%s;">
        <button id="fw-verify-btn" type="button" class="verify-btn">
          <span class="chk-box" aria-hidden="true"></span>
          <span>Verify you are human</span>
        </button>
      </div>
      <div id="fw-progress" style="display:%s;">
        <div class="track"><div id="fw-bar" class="bar"></div></div>
      </div>
      <div id="fw-status" class="status">%s</div>
      <div id="fw-actions" class="actions">
        <button id="fw-retry" type="button" class="btn">Try again</button>
      </div>
    </div>
    <noscript>
      <style>#fw-js-box { display: none; }</style>
      <p class="noscript-msg">Please enable JavaScript to continue.</p>
    </noscript>
    <div class="footer">Fairway &middot; %s</div>
  </main>
  <script id="fairway-pow-cfg" type="application/json">%s</script>
  <script>
  (function () {
    var cfgEl = document.getElementById("fairway-pow-cfg");
    var interactEl = document.getElementById("fw-interact");
    var verifyBtn = document.getElementById("fw-verify-btn");
    var progressEl = document.getElementById("fw-progress");
    var barEl = document.getElementById("fw-bar");
    var statusEl = document.getElementById("fw-status");
    var actionsEl = document.getElementById("fw-actions");
    var retryBtn = document.getElementById("fw-retry");
    if (!cfgEl) return;
    var cfg = JSON.parse(cfgEl.textContent);
    var loadedAt = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    var lastInputKind = "pointer";
    var interactionMeta = null;

    var K = new Uint32Array([
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ]);
    var W = new Uint32Array(64);
    function checkPow(prefixBytes, nonceStr, diff) {
      var pLen = prefixBytes.length, nLen = nonceStr.length, len = pLen + nLen;
      var paddedLen = ((len + 9 + 63) >> 6) << 6;
      var buf = new Uint8Array(paddedLen);
      buf.set(prefixBytes, 0);
      for (var i = 0; i < nLen; i++) buf[pLen + i] = nonceStr.charCodeAt(i);
      buf[len] = 0x80;
      var bits = len * 8;
      buf[paddedLen - 4] = (bits >>> 24) & 255;
      buf[paddedLen - 3] = (bits >>> 16) & 255;
      buf[paddedLen - 2] = (bits >>> 8) & 255;
      buf[paddedLen - 1] = bits & 255;
      var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
          h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
      for (var off = 0; off < paddedLen; off += 64) {
        for (var j = 0; j < 16; j++) {
          var o = off + (j << 2);
          W[j] = ((buf[o] << 24) | (buf[o + 1] << 16) | (buf[o + 2] << 8) | buf[o + 3]) >>> 0;
        }
        for (var j = 16; j < 64; j++) {
          var x = W[j - 15], s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
          var y = W[j - 2], s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
          W[j] = (W[j - 16] + s0 + W[j - 7] + s1) >>> 0;
        }
        var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
        for (var j = 0; j < 64; j++) {
          var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
          var ch = (e & f) ^ ((~e) & g);
          var t1 = (h + S1 + ch + K[j] + W[j]) >>> 0;
          var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
          var maj = (a & b) ^ (a & c) ^ (b & c);
          var t2 = (S0 + maj) >>> 0;
          h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
        }
        h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
      }
      return diff >= 8 ? (h0 === 0) : ((h0 >>> ((8 - diff) * 4)) === 0);
    }

    var workerSrc =
      "var K=new Uint32Array([" + Array.prototype.join.call(K, ",") + "]);\n" +
      "var W=new Uint32Array(64);\n" +
      checkPow.toString() + "\n" +
      "self.onmessage=function(ev){" +
      "var d=ev.data,prefix=new TextEncoder().encode(d.challenge+':');" +
      "var nonce=d.start,step=d.step,diff=d.difficulty;" +
      "while(true){var ns=String(nonce);if(checkPow(prefix,ns,diff)){" +
      "self.postMessage({found:true,nonce:ns});return;}" +
      "nonce+=step;}};";

    var solved = false;
    var started = false;
    var workers = [];

    function stopWorkers() {
      for (var i = 0; i < workers.length; i++) {
        try { workers[i].terminate(); } catch (e) {}
      }
      workers = [];
    }

    function fail(msg) {
      stopWorkers();
      if (progressEl) progressEl.style.display = "block";
      barEl.className = "bar err";
      statusEl.className = "status err";
      statusEl.textContent = msg || "Verification failed.";
      actionsEl.style.display = "block";
    }

    function submitSolution(nonce) {
      if (solved) return;
      solved = true;
      stopWorkers();
      statusEl.textContent = "Finishing up\u2026";
      var bodyObj = { challenge: cfg.challenge, nonce: nonce, redir: cfg.redir };
      if (cfg.interactive && interactionMeta) {
        bodyObj.meta = interactionMeta;
      }
      fetch(cfg.verify_url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(bodyObj)
      }).then(function (resp) {
        return resp.json().then(function (data) { return { ok: resp.ok, data: data }; });
      }).then(function (res) {
        if (res.ok && res.data && res.data.ok) {
          barEl.className = "bar done";
          statusEl.textContent = "Verified \u2014 redirecting\u2026";
          window.location.replace(res.data.redirect || cfg.redir || "/");
        } else {
          fail((res.data && res.data.error) ? ("Verification rejected: " + res.data.error) : "Verification rejected.");
        }
      }).catch(function () {
        fail("Network error. Please try again.");
      });
    }

    if (retryBtn) {
      retryBtn.addEventListener("click", function () { window.location.reload(); });
    }

    function runMainThreadFallback() {
      var prefix = new TextEncoder().encode(cfg.challenge + ":");
      var nonce = 0;
      function step() {
        if (solved) return;
        for (var i = 0; i < 2500; i++) {
          var ns = String(nonce++);
          if (checkPow(prefix, ns, cfg.difficulty)) {
            submitSolution(ns);
            return;
          }
        }
        setTimeout(step, 0);
      }
      step();
    }

    function startSolve() {
      if (started || solved) return;
      started = true;
      if (interactEl) interactEl.style.display = "none";
      if (progressEl) progressEl.style.display = "block";
      statusEl.className = "status";
      statusEl.textContent = "Verifying\u2026";
      try {
        if (typeof Worker === "undefined" || typeof Blob === "undefined") {
          runMainThreadFallback();
          return;
        }
        var blobUrl = URL.createObjectURL(new Blob([workerSrc], { type: "application/javascript" }));
        var threads = Math.max(1, Math.min(navigator.hardwareConcurrency || 4, 8));
        for (var i = 0; i < threads; i++) {
          var w = new Worker(blobUrl);
          w.onmessage = function (ev) {
            if (solved) return;
            var d = ev.data || {};
            if (d.found) {
              URL.revokeObjectURL(blobUrl);
              submitSolution(d.nonce);
            }
          };
          w.onerror = function () {
            if (!solved) {
              stopWorkers();
              URL.revokeObjectURL(blobUrl);
              runMainThreadFallback();
            }
          };
          w.postMessage({ challenge: cfg.challenge, difficulty: cfg.difficulty, start: i, step: threads });
          workers.push(w);
        }
      } catch (e) {
        runMainThreadFallback();
      }
    }

    if (cfg.interactive && verifyBtn) {
      verifyBtn.addEventListener("pointerdown", function (ev) {
        lastInputKind = (ev.pointerType === "touch") ? "touch" : "pointer";
      });
      verifyBtn.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") lastInputKind = "keyboard";
      });
      verifyBtn.addEventListener("click", function (ev) {
        if (!ev.isTrusted) {
          statusEl.className = "status err";
          statusEl.textContent = "Please click the button directly to verify.";
          return;
        }
        if (document.hidden || (document.visibilityState && document.visibilityState !== "visible")) {
          statusEl.className = "status err";
          statusEl.textContent = "Please return to this tab and try again.";
          return;
        }
        var nowTs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        interactionMeta = {
          trusted: true,
          visible: true,
          interaction: lastInputKind,
          elapsed_ms: Math.max(0, Math.round(nowTs - loadedAt))
        };
        verifyBtn.disabled = true;
        startSolve();
      });
    } else {
      startSolve();
    }
  })();
  </script>
</body>
</html>
`
