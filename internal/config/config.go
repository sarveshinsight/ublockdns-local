package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

// ListFileHash returns a deterministic 16-byte (32-hex-char) SHA-256 prefix for a list URL.
func ListFileHash(rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	return hex.EncodeToString(sum[:16])
}

const (
	MaxUpstreams   = 8
	MaxBlocklists  = 32
	MaxBlocklistUL = 512
	MaxCustomRules = 10000
	MaxCustomRuleL = 512
)

type Config struct {
	UpstreamDNS string   `yaml:"upstream_dns" json:"upstream_dns"`
	ListenAddr  string   `yaml:"listen_addr" json:"listen_addr"`
	Blocklists  []string `yaml:"blocklists" json:"blocklists"`
	CustomRules []string `yaml:"custom_rules" json:"custom_rules"`
}

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	// lookupIPFunc allows deterministic DNS resolution testing without external network.
	lookupIPFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		return net.DefaultResolver.LookupIPAddr(ctx, host)
	}
)

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:53"
	}
	if cfg.UpstreamDNS == "" {
		cfg.UpstreamDNS = "1.1.1.1:53"
	}
	cfg.CustomRules = normalizeCustomRules(cfg.CustomRules)
	return &cfg, nil
}

func SaveConfig(filename string, cfg *Config) error {
	if cfg == nil {
		return errors.New("config is nil")
	}
	cfgCopy := *cfg
	cfgCopy.CustomRules = normalizeCustomRules(cfg.CustomRules)

	data, err := yaml.Marshal(&cfgCopy)
	if err != nil {
		return err
	}

	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	tmp, err := os.CreateTemp(dir, filepath.Base(filename)+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, filename); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	renamed = true
	return nil
}

// ValidateConfig verifies upstream DNS servers, blocklist URLs, and custom rules.
func ValidateConfig(cfg *Config, catalog []ListInfo) error {
	if cfg == nil {
		return errors.New("config is required")
	}

	if err := validateUpstreamDNS(cfg.UpstreamDNS); err != nil {
		return err
	}
	if err := validateBlocklists(cfg.Blocklists, catalog); err != nil {
		return err
	}
	if err := validateCustomRules(cfg.CustomRules); err != nil {
		return err
	}
	return nil
}

func validateUpstreamDNS(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("upstream_dns cannot be empty")
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) > MaxUpstreams {
		return fmt.Errorf("upstream_dns exceeds maximum of %d servers", MaxUpstreams)
	}
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" {
			return errors.New("upstream_dns contains an empty entry")
		}
		if hasControlOrNewline(entry) || strings.ContainsAny(entry, " \t") {
			return fmt.Errorf("invalid upstream_dns entry: %q", entry)
		}
		host, portStr, err := net.SplitHostPort(entry)
		if err != nil || host == "" || portStr == "" {
			return fmt.Errorf("upstream_dns entry %q must be host:port or ip:port", entry)
		}
		if !isDigitsOnly(portStr) {
			return fmt.Errorf("invalid upstream_dns port %q", portStr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("upstream_dns port out of range in %q", entry)
		}

		if ip := net.ParseIP(host); ip != nil {
			if addr, ok := netip.AddrFromSlice(ip); ok {
				addr = addr.Unmap()
				if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || (addr.Is4() && addr.As4()[0] == 0) {
					return fmt.Errorf("upstream_dns address %q cannot be loopback, unspecified, or multicast", entry)
				}
			} else {
				return fmt.Errorf("invalid upstream_dns IP %q", host)
			}
		} else {
			if isLocalHostname(host) || !isValidHostname(host) {
				return fmt.Errorf("invalid upstream_dns hostname %q", host)
			}
		}
	}
	return nil
}

func validateBlocklists(lists []string, catalog []ListInfo) error {
	if len(lists) > MaxBlocklists {
		return fmt.Errorf("blocklists exceeds maximum of %d lists", MaxBlocklists)
	}
	catalogSet := make(map[string]bool, len(catalog))
	for _, item := range catalog {
		catalogSet[item.URL] = true
	}

	for _, rawURL := range lists {
		if rawURL == "" {
			return errors.New("blocklist URL cannot be empty")
		}
		if len(rawURL) > MaxBlocklistUL {
			return fmt.Errorf("blocklist URL exceeds %d characters", MaxBlocklistUL)
		}
		if hasControlOrNewline(rawURL) || strings.TrimSpace(rawURL) != rawURL {
			return fmt.Errorf("blocklist URL contains invalid whitespace or control characters")
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fmt.Errorf("blocklist URL %q must be a valid https:// URL", rawURL)
		}
		if catalogSet[rawURL] {
			continue
		}

		host := u.Hostname()
		if host == "" {
			return fmt.Errorf("blocklist URL %q missing hostname", rawURL)
		}
		if isBlockedHostname(host) {
			return fmt.Errorf("blocklist host %q is not permitted", host)
		}
		if ip := net.ParseIP(host); ip != nil {
			if IsBlockedIP(ip) {
				return fmt.Errorf("blocklist IP %q is not a public address", host)
			}
			continue
		}
		if !isValidHostname(host) || !strings.Contains(host, ".") {
			return fmt.Errorf("blocklist hostname %q is invalid", host)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := lookupIPFunc(ctx, host)
		cancel()
		if err == nil {
			if len(ips) == 0 {
				return fmt.Errorf("blocklist hostname %q resolved to no addresses", host)
			}
			for _, ipAddr := range ips {
				if IsBlockedIP(ipAddr.IP) {
					return fmt.Errorf("blocklist hostname %q resolves to non-public address %s", host, ipAddr.IP.String())
				}
			}
		}
	}
	return nil
}

func validateCustomRules(rules []string) error {
	if len(rules) > MaxCustomRules {
		return fmt.Errorf("custom_rules exceeds maximum of %d rules", MaxCustomRules)
	}
	for _, r := range rules {
		if len(r) > MaxCustomRuleL {
			return fmt.Errorf("custom rule exceeds %d characters", MaxCustomRuleL)
		}
		if hasControlOrNewline(r) {
			return errors.New("custom rule contains disallowed newline, null byte, or control character")
		}
		if strings.TrimSpace(r) == "" {
			return errors.New("custom rule cannot be empty")
		}
	}
	return nil
}

// IsBlockedIP returns true if ip is loopback, private, link-local, unspecified,
// multicast, CGNAT, or otherwise non-public (including IPv4-mapped IPv6 forms).
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	if cgnatPrefix.Contains(addr) {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || addr == netip.MustParseAddr("255.255.255.255") {
			return true
		}
	}
	return false
}

// IsBlockedHostname returns true for local/internal hostnames unsuitable for remote fetches.
func IsBlockedHostname(host string) bool {
	return isBlockedHostname(host)
}

func isLocalHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || isLocalHostname(h) {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".arpa", ".lan", ".home"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func isValidHostname(host string) bool {
	h := strings.TrimSuffix(host, ".")
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasControlOrNewline(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func normalizeCustomRules(rules []string) []string {
	if len(rules) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(rules))
	for _, raw := range rules {
		cleaned := strings.Map(func(r rune) rune {
			if r == 0 || r == '\n' || r == '\r' || unicode.IsControl(r) {
				return -1
			}
			return r
		}, raw)
		cleaned = strings.TrimSpace(cleaned)
		if cleaned != "" {
			out = append(out, cleaned)
		}
	}
	return out
}
