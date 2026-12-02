package fairway

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// resolveClientIP determines the real client IP without trusting forwarding headers from untrusted peers.
func resolveClientIP(r *http.Request, state *MatcherState) netip.Addr {
	peerIP, hasPeer := parseIPFromHostPort(r.RemoteAddr)

	// Prefer Caddy's built-in trusted_proxies resolution if Caddy already resolved a different valid IP.
	if v, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && v != "" {
		if caddyIP, err := parseAddrClean(v); err == nil {
			if !hasPeer || caddyIP != peerIP {
				return caddyIP
			}
		}
	}

	if !hasPeer {
		return netip.Addr{}
	}

	if state == nil {
		return peerIP
	}

	// ONLY trust CF-Connecting-IP when the direct peer matches explicit Cloudflare proxy ranges.
	if state.IsCloudflareProxy(peerIP) {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if addr, err := parseAddrClean(cfIP); err == nil {
				return addr
			}
		}
	}

	if !state.IsTrustedProxy(peerIP) && !state.IsCloudflareProxy(peerIP) {
		return peerIP
	}

	// Inspect all X-Forwarded-For header values from last header to first, splitting each right-to-left.
	// On an unparseable token, stop walking immediately and return the last valid IP (or peerIP).
	xffHeaders := r.Header.Values("X-Forwarded-For")
	if len(xffHeaders) > 0 {
		lastValid := peerIP
		for h := len(xffHeaders) - 1; h >= 0; h-- {
			parts := strings.Split(xffHeaders[h], ",")
			for i := len(parts) - 1; i >= 0; i-- {
				addr, err := parseAddrClean(parts[i])
				if err != nil {
					return lastValid
				}
				lastValid = addr
				if !state.IsTrustedProxy(addr) && !state.IsCloudflareProxy(addr) {
					return addr
				}
			}
		}
		return lastValid
	}

	return peerIP
}

func parseIPFromHostPort(remoteAddr string) (netip.Addr, bool) {
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := parseAddrClean(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func parseAddrClean(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap().WithZone(""), nil
}
