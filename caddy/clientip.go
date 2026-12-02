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

	if state == nil || !state.IsTrustedProxy(peerIP) {
		return peerIP
	}

	// Direct peer is a trusted proxy: check CF-Connecting-IP first.
	if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
		if addr, err := parseAddrClean(cfIP); err == nil {
			return addr
		}
	}

	// Inspect X-Forwarded-For right-to-left, skipping any trusted proxy IPs.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			addr, err := parseAddrClean(parts[i])
			if err != nil {
				continue
			}
			if !state.IsTrustedProxy(addr) {
				return addr
			}
		}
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
	return addr.Unmap(), nil
}
