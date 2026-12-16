package config

import (
	"strings"
	"testing"
	"time"
)

func replicatingNode() Config {
	c := Default()
	c.Cluster.Enabled = true
	c.Cluster.Secret = "a-long-cluster-secret"
	c.Cluster.Peers = []string{"https://mx2.example.com"}
	c.Cluster.AdvertiseURL = "https://mx1.example.com"
	c.Cluster.Replication.Enabled = true
	return c
}

func TestReplicationDefaultsAreValid(t *testing.T) {
	c := replicatingNode()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Cluster.Replication.TakeoverAfter != 30*time.Minute || c.Cluster.Replication.Required {
		t.Fatalf("defaults = %+v", c.Cluster.Replication)
	}
}

func TestReplicationSettingsMustMakeSense(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Config)
		want   string
	}{
		"no cluster":     {func(c *Config) { c.Cluster.Enabled = false }, "needs cluster.enabled"},
		"no peers":       {func(c *Config) { c.Cluster.Peers = nil }, "cluster.peers"},
		"no advertise":   {func(c *Config) { c.Cluster.AdvertiseURL = "" }, "advertise_url"},
		"zero timeout":   {func(c *Config) { c.Cluster.Replication.Timeout = 0 }, "timeout"},
		"quick takeover": {func(c *Config) { c.Cluster.Replication.TakeoverAfter = time.Minute }, "three cluster intervals"},
	} {
		t.Run(name, func(t *testing.T) {
			c := replicatingNode()
			tc.change(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want an error about %q", err, tc.want)
			}
		})
	}
}

func TestReplicationEnvironment(t *testing.T) {
	t.Setenv("XERONMX_CLUSTER_REPLICATION_ENABLED", "true")
	t.Setenv("XERONMX_CLUSTER_REPLICATION_REQUIRED", "true")
	t.Setenv("XERONMX_CLUSTER_REPLICATION_TAKEOVER_AFTER", "2h")
	c := Default()
	applyEnv(&c)
	r := c.Cluster.Replication
	if !r.Enabled || !r.Required || r.TakeoverAfter != 2*time.Hour {
		t.Fatalf("replication from the environment = %+v", r)
	}
}
