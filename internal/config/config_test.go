package config

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateConfigValidAndRepoCatalog(t *testing.T) {
	cfg := &Config{
		UpstreamDNS: "1.1.1.1:853, 9.9.9.9:853",
		ListenAddr:  "0.0.0.0:53",
		Blocklists:  []string{Catalog[0].URL, Catalog[1].URL},
		CustomRules: []string{"@@||youtube.com^", "||ads.example.com^"},
	}
	if err := ValidateConfig(cfg, Catalog); err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
}

func TestValidateConfigRejectsBadUpstreams(t *testing.T) {
	cases := []string{
		"",
		"1.1.1.1",
		"1.1.1.1:",
		"1.1.1.1:0",
		"1.1.1.1:70000",
		"1.1.1.1:+53",
		"127.0.0.1:53",
		"0.0.0.0:53",
		"[::1]:53",
		"[::]:53",
		"localhost:53",
		"1.1.1.1:53,",
		"1.1.1.1:53,8.8.8.8:53,9.9.9.9:53,1.0.0.1:53,8.8.4.4:53,94.140.14.14:53,94.140.15.15:53,1.1.1.2:53,1.1.1.3:53",
	}
	for _, up := range cases {
		cfg := &Config{UpstreamDNS: up}
		if err := ValidateConfig(cfg, Catalog); err == nil {
			t.Errorf("expected error for upstream %q, got nil", up)
		}
	}
}

func TestValidateConfigRejectsBadBlocklistsAndSSRF(t *testing.T) {
	origLookup := lookupIPFunc
	defer func() { lookupIPFunc = origLookup }()
	lookupIPFunc = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind.example.com":
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "public.example.com":
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		default:
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		}
	}

	if err := ValidateConfig(&Config{
		UpstreamDNS: "1.1.1.1:53",
		Blocklists:  []string{"https://public.example.com/list.txt"},
	}, Catalog); err != nil {
		t.Fatalf("expected public custom blocklist to pass, got: %v", err)
	}

	badURLs := []string{
		"http://example.com/list.txt",
		"https://127.0.0.1/list.txt",
		"https://10.0.0.1/list.txt",
		"https://192.168.1.1/list.txt",
		"https://169.254.169.254/latest/meta-data",
		"https://[::1]/list.txt",
		"https://[::ffff:127.0.0.1]/list.txt",
		"https://localhost/list.txt",
		"https://rebind.example.com/list.txt",
		"https://example.com/" + strings.Repeat("a", 512),
	}
	for _, u := range badURLs {
		cfg := &Config{
			UpstreamDNS: "1.1.1.1:53",
			Blocklists:  []string{u},
		}
		if err := ValidateConfig(cfg, Catalog); err == nil {
			t.Errorf("expected error for blocklist URL %q", u)
		}
	}

	tooMany := make([]string, 33)
	for i := range tooMany {
		tooMany[i] = Catalog[0].URL
	}
	if err := ValidateConfig(&Config{UpstreamDNS: "1.1.1.1:53", Blocklists: tooMany}, Catalog); err == nil {
		t.Fatalf("expected error for >32 blocklists")
	}
}

func TestValidateConfigRejectsBadCustomRules(t *testing.T) {
	badRules := []string{
		"||ads.com^\n||evil.com^",
		"||ads.com^\r",
		"||ads.com^\x00",
		"||ads.com^\t",
		strings.Repeat("a", 513),
		"   ",
	}
	for _, r := range badRules {
		cfg := &Config{
			UpstreamDNS: "1.1.1.1:53",
			CustomRules: []string{r},
		}
		if err := ValidateConfig(cfg, Catalog); err == nil {
			t.Errorf("expected error for custom rule %q", r)
		}
	}

	tooMany := make([]string, 10001)
	for i := range tooMany {
		tooMany[i] = "||example.com^"
	}
	if err := ValidateConfig(&Config{UpstreamDNS: "1.1.1.1:53", CustomRules: tooMany}, Catalog); err == nil {
		t.Fatalf("expected error for >10000 custom rules")
	}
}

func TestSaveAndLoadPreservesDotCaretAndAtomicSave(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := &Config{
		UpstreamDNS: "1.1.1.1:853",
		ListenAddr:  "0.0.0.0:53",
		Blocklists:  []string{Catalog[0].URL},
		CustomRules: []string{"  ||foo.co.uk.^  ", "@@||bar.com^"},
	}
	if err := SaveConfig(path, cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded.CustomRules) != 2 || loaded.CustomRules[0] != "||foo.co.uk.^" {
		t.Fatalf("expected .^ preserved and whitespace trimmed, got %#v", loaded.CustomRules)
	}

	// Ensure no leftover .tmp files remain.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" {
		t.Fatalf("unexpected files in config dir: %+v", entries)
	}
}
