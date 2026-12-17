package fairway

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const PluginVersion = "1.0.0"

// Config holds the node-level Fairway configuration parsed from environment variables.
type Config struct {
	CentralURL        string
	EnrollToken       string
	NodeName          string
	NodeTags          []string
	SyncInterval      time.Duration
	FlushInterval     time.Duration
	BlockMode         string
	BlockStatus       int
	DryRun            bool
	AllowInsecureHTTP bool
	LogStaticAssets   bool
}

var (
	tailscaleCGNAT = netip.MustParsePrefix("100.64.0.0/10")
	ulaIPv6        = netip.MustParsePrefix("fc00::/7")
)

// LoadConfigFromEnv parses FAIRWAY_* environment variables with defaults.
func LoadConfigFromEnv() Config {
	nodeName := strings.TrimSpace(os.Getenv("FAIRWAY_NODE_NAME"))
	if nodeName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			nodeName = h
		} else {
			nodeName = "caddy-node"
		}
	}

	syncInterval := 15 * time.Second
	if raw := strings.TrimSpace(os.Getenv("FAIRWAY_SYNC_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			syncInterval = d
		}
	}

	flushInterval := 5 * time.Second
	if raw := strings.TrimSpace(os.Getenv("FAIRWAY_FLUSH_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			flushInterval = d
		}
	}

	blockMode := strings.ToLower(strings.TrimSpace(os.Getenv("FAIRWAY_BLOCK_MODE")))
	switch blockMode {
	case "html", "plain", "custom_status":
	default:
		blockMode = "html"
	}

	blockStatus := 403
	if raw := strings.TrimSpace(os.Getenv("FAIRWAY_BLOCK_STATUS")); raw != "" {
		if code, err := strconv.Atoi(raw); err == nil && code >= 400 && code <= 599 {
			blockStatus = code
		}
	}

	return Config{
		CentralURL:        strings.TrimRight(strings.TrimSpace(os.Getenv("FAIRWAY_URL")), "/"),
		EnrollToken:       strings.TrimSpace(os.Getenv("FAIRWAY_ENROLL_TOKEN")),
		NodeName:          nodeName,
		NodeTags:          parseTagsEnv("FAIRWAY_NODE_TAGS"),
		SyncInterval:      syncInterval,
		FlushInterval:     flushInterval,
		BlockMode:         blockMode,
		BlockStatus:       blockStatus,
		DryRun:            parseBoolEnv("FAIRWAY_DRY_RUN", false),
		AllowInsecureHTTP: parseBoolEnv("FAIRWAY_ALLOW_INSECURE_HTTP", false),
		LogStaticAssets:   parseBoolEnv("FAIRWAY_LOG_STATIC_ASSETS", true),
	}
}

func parseBoolEnv(key string, def bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if raw == "" {
		return def
	}
	return raw == "1" || raw == "true" || raw == "yes" || raw == "on"
}

func parseTagsEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var tags []string
	for _, part := range strings.Split(raw, ",") {
		tag := strings.ToLower(strings.TrimSpace(part))
		if tag == "" {
			continue
		}
		if _, exists := seen[tag]; exists {
			continue
		}
		seen[tag] = struct{}{}
		tags = append(tags, tag)
		if len(tags) >= 16 {
			break
		}
	}
	return tags
}

// ValidateCentralURL ensures plain HTTP is only used for private/loopback/internal hosts unless explicitly allowed.
func ValidateCentralURL(rawURL string, allowInsecureHTTP bool) error {
	if rawURL == "" {
		return fmt.Errorf("FAIRWAY_URL is not set")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid FAIRWAY_URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return fmt.Errorf("unsupported FAIRWAY_URL scheme %q (expected https or http)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("FAIRWAY_URL missing hostname")
	}
	if scheme == "https" {
		return nil
	}
	if allowInsecureHTTP {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if isPrivateOrLocalAddr(addr) {
			return nil
		}
		return fmt.Errorf("refusing plain http:// FAIRWAY_URL to public IP %s without FAIRWAY_ALLOW_INSECURE_HTTP=true", addr)
	}

	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") ||
		!strings.Contains(lower, ".") {
		return nil
	}
	return fmt.Errorf("refusing plain http:// FAIRWAY_URL to public host %q without FAIRWAY_ALLOW_INSECURE_HTTP=true", host)
}

func isPrivateOrLocalAddr(addr netip.Addr) bool {
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		tailscaleCGNAT.Contains(addr) || ulaIPv6.Contains(addr)
}
