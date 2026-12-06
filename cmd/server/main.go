package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ugzv/ublockdnsclient/internal/api"
	"github.com/ugzv/ublockdnsclient/internal/config"
	"github.com/ugzv/ublockdnsclient/internal/db"
	"github.com/ugzv/ublockdnsclient/internal/resolver"
	"github.com/ugzv/ublockdnsclient/internal/updater"
)

func main() {
	log.Println("Starting local UblockDNS server...")

	// Load configuration
	configPath := "config.yaml"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("Failed to load config from %s: %v", configPath, err)
	}

	log.Printf("Loaded config: %v blocklists, %v custom rules", len(cfg.Blocklists), len(cfg.CustomRules))

	dataDir := "./data"
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		log.Fatalf("Failed to create data directory %s: %v", dataDir, err)
	}

	// Initialize SQLite Database
	if err := db.InitDB(dataDir); err != nil {
		log.Fatalf("Failed to initialize SQLite database: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("Failed to close SQLite database: %v", err)
		}
	}()

	// Initialize DNS server with nil engine
	server := resolver.NewServer(cfg.ListenAddr, cfg.UpstreamDNS, nil)
	server.SetDataDir(dataDir)

	apiAddr := strings.TrimSpace(os.Getenv("UBLOCKDNS_API_ADDR"))
	if apiAddr == "" {
		apiAddr = "127.0.0.1:8080"
	}

	updaterSvc := updater.NewUpdater(dataDir, nil)
	apiServer := api.NewServer(apiAddr, cfg, server, configPath, updaterSvc)
	apiServer.SetDataDir(dataDir)

	// Wire updater callbacks through apiServer.GetConfigSnapshot so concurrent config edits are race-free.
	updaterSvc.SetExtraURLsFunc(func() []string {
		return apiServer.GetConfigSnapshot().Blocklists
	})
	updaterSvc.SetOnSyncComplete(func() {
		cfgSnap := apiServer.GetConfigSnapshot()
		if err := server.ReloadConfig(&cfgSnap); err != nil {
			log.Printf("Failed to reload config after master sync: %v", err)
		} else {
			log.Println("Successfully reloaded config after master sync")
		}
	})

	// Load blocklists asynchronously so UI starts immediately
	go func() {
		cfgSnap := apiServer.GetConfigSnapshot()
		if err := server.ReloadConfig(&cfgSnap); err != nil {
			log.Printf("Failed to initialize filtering engine: %v", err)
		} else {
			log.Println("Filtering engine initialized")
		}
	}()

	// Start DNS server in background
	go func() {
		if err := server.ListenAndServe(); err != nil {
			log.Fatalf("DNS server failed: %v", err)
		}
	}()

	updaterCtx, cancelUpdater := context.WithCancel(context.Background())
	defer cancelUpdater()
	go updaterSvc.Start(updaterCtx)

	// Start API server in background
	go func() {
		if err := apiServer.Start(); err != nil {
			log.Fatalf("API server failed: %v", err)
		}
	}()

	// Wait for interrupt signal to gracefully shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down server...")
	cancelUpdater()

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()

	if err := apiServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("API server shutdown warning: %v", err)
	}
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("DNS server shutdown warning: %v", err)
	}
	log.Println("Logs and history saved. Goodbye!")
}
