package config

import (
	"testing"
	"time"
)

func TestTheExampleConfigurationLoadsWithTheNewSettings(t *testing.T) {
	cfg, err := Load("../../xeronmx.example.yaml")
	if err != nil {
		t.Fatalf("the example configuration does not load: %v", err)
	}
	if cfg.Health.IdleInterval != 2*time.Minute || !cfg.Outbound.MTASTS || cfg.Outbound.DANE.Enabled ||
		cfg.SMTP.RecipientVerification.MaxPerMinute != 60 || !cfg.Alerts.OutageReport || cfg.ARC.Domain != "" ||
		cfg.SMTP.RecipientSyncInterval != time.Hour {
		t.Fatalf("unexpected defaults from the example: %+v", cfg)
	}
}

func TestNewSettingsAreValidated(t *testing.T) {
	cases := map[string]func(*Config){
		"dane without resolver":  func(c *Config) { c.Outbound.DANE.Enabled = true },
		"arc domain":             func(c *Config) { c.ARC.Domain = "no dot" },
		"negative idle":          func(c *Config) { c.Health.IdleInterval = -time.Second },
		"report wait":            func(c *Config) { c.Alerts.ReportMaxWait = time.Second },
		"verification timeout":   func(c *Config) { c.SMTP.RecipientVerification.Timeout = 0 },
		"sync interval":          func(c *Config) { c.SMTP.RecipientSyncInterval = time.Minute },
		"negative callout limit": func(c *Config) { c.SMTP.RecipientVerification.MaxPerMinute = -1 },
	}
	for name, change := range cases {
		cfg := Default()
		change(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg := Default()
	cfg.Outbound.DANE = DANEConfig{Enabled: true, Resolver: "127.0.0.1:53"}
	cfg.ARC.Domain = "xeron.example"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid settings refused: %v", err)
	}
}

func TestNewEnvironmentVariables(t *testing.T) {
	t.Setenv("XERONMX_HEALTH_IDLE_INTERVAL", "5m")
	t.Setenv("XERONMX_ARC_DOMAIN", "xeron.example")
	t.Setenv("XERONMX_OUTBOUND_DANE_ENABLED", "true")
	t.Setenv("XERONMX_OUTBOUND_DANE_RESOLVER", "127.0.0.1:53")
	t.Setenv("XERONMX_HTTP_REQUIRE_ADMIN_2FA", "true")
	t.Setenv("XERONMX_ALERTS_REPORT_MAX_WAIT", "2h")
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Health.IdleInterval != 5*time.Minute || cfg.ARC.Domain != "xeron.example" || !cfg.Outbound.DANE.Enabled ||
		!cfg.HTTP.RequireAdmin2FA || cfg.Alerts.ReportMaxWait != 2*time.Hour {
		t.Fatalf("environment not applied: %+v", cfg)
	}
}
