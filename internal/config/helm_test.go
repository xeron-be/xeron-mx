package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var configMapBlock = regexp.MustCompile(`(?s)kind: ConfigMap.*?\n  xeronmx\.yaml: \|\n(.*?)(?:\n---|\z)`)

func TestHelmChartRendersLoadableConfig(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed; the CI chart job installs it")
	}

	chart, err := filepath.Abs(filepath.Join("..", "..", "deploy", "helm", "xeronmx"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(chart, "Chart.yaml")); err != nil {
		t.Skipf("chart not found at %s", chart)
	}

	t.Setenv("XERONMX_CLUSTER_SECRET", "a shared secret of sixteen plus")
	t.Setenv("XERONMX_SES_ACCESS_KEY_ID", "AKIDTEST")
	t.Setenv("XERONMX_SES_SECRET_ACCESS_KEY", "test")

	cases := []struct {
		name  string
		args  []string
		check func(*testing.T, *Config)
	}{
		{"defaults", nil, func(t *testing.T, c *Config) {
			if !c.SMTP.SenderAuth || c.Queue.Bounces != BouncesAuthenticated {
				t.Fatalf("sender_auth %v, bounces %q; want the daemon's defaults", c.SMTP.SenderAuth, c.Queue.Bounces)
			}
			if c.HTTP.BaseURL != "" || len(c.HTTP.TrustedProxies) != 0 {
				t.Fatalf("base_url %q, trusted_proxies %v without an ingress", c.HTTP.BaseURL, c.HTTP.TrustedProxies)
			}
		}},
		{"sender auth and bounces off", []string{
			"--set", "smtp.senderAuth=false",
			"--set", "queue.bounces=off",
		}, func(t *testing.T, c *Config) {
			if c.SMTP.SenderAuth || c.Queue.Bounces != BouncesOff {
				t.Fatalf("sender_auth %v, bounces %q; want both off", c.SMTP.SenderAuth, c.Queue.Bounces)
			}
		}},
		{"proxy protocol", []string{
			"--set", "smtp.proxyProtocolTrusted={10.0.0.0/8,192.0.2.7}",
		}, func(t *testing.T, c *Config) {
			if len(c.SMTP.ProxyProtocolTrusted) != 2 || c.SMTP.ProxyProtocolTrusted[0] != "10.0.0.0/8" {
				t.Fatalf("proxy_protocol_trusted = %v", c.SMTP.ProxyProtocolTrusted)
			}
		}},
		{"cluster", []string{
			"--set", "replicaCount=3",
			"--set", "cluster.enabled=true",
			"--set", "cluster.syncConfig=true",
		}, nil},
		{"replicated cluster", []string{
			"--set", "replicaCount=3",
			"--set", "cluster.enabled=true",
			"--set", "cluster.replication.enabled=true",
			"--set", "cluster.replication.required=true",
			"--set", "cluster.replication.takeoverAfter=45m",
		}, func(t *testing.T, c *Config) {
			r := c.Cluster.Replication
			if !r.Enabled || !r.Required || r.TakeoverAfter.String() != "45m0s" || r.Timeout.String() != "30s" {
				t.Fatalf("replication = %+v", r)
			}
		}},
		{"oidc", []string{
			"--set", "oidc.enabled=true",
			"--set", "oidc.issuer=https://id.example.com",
			"--set", "oidc.clientID=xeronmx",
			"--set", "ui.baseURL=https://mx2.example.com",
		}, nil},
		{"submission through ses", []string{
			"--set", "submission.enabled=true",
			"--set", "submission.relayHost=email-smtp.eu-west-3.amazonaws.com",
			"--set", "submission.requireTLS=false",
			"--set", "submission.ses.region=eu-west-3",
			"--set", "submission.ses.configurationSet=xeronmx",
			"--set", "submission.ses.eventsQueueURL=https://sqs.eu-west-3.amazonaws.com/1/xeronmx-ses-events",
		}, func(t *testing.T, c *Config) {
			if c.Outbound.SES.Region != "eu-west-3" || c.Outbound.SES.CheckInterval.String() != "15m0s" ||
				!c.Outbound.SES.ReputationEnabled() || c.Outbound.SES.Protection.SuspendComplaints != 2 {
				t.Fatalf("ses = %+v", c.Outbound.SES)
			}
		}},
		{"submission and tls", []string{
			"--set", "submission.enabled=true",
			"--set", "submission.relayHost=smtp.example.com",
			"--set", "smtp.tlsSecretName=mx2-tls",
			"--set", "ui.ingress.enabled=true",
			"--set", "ui.ingress.host=mx2.example.com",
		}, func(t *testing.T, c *Config) {
			if c.HTTP.BaseURL != "https://mx2.example.com" {
				t.Fatalf("base_url = %q; want it built from the ingress host", c.HTTP.BaseURL)
			}
			if len(c.HTTP.TrustedProxies) == 0 {
				t.Fatal("trusted_proxies is empty behind the ingress; every login would share the controller's address")
			}
		}},
		{"explicit base url and proxies", []string{
			"--set", "ui.ingress.enabled=true",
			"--set", "ui.ingress.host=mx2.example.com",
			"--set", "ui.baseURL=https://panel.example.com",
			"--set", "ui.trustedProxies={10.42.0.0/16}",
		}, func(t *testing.T, c *Config) {
			if c.HTTP.BaseURL != "https://panel.example.com" {
				t.Fatalf("base_url = %q", c.HTTP.BaseURL)
			}
			if len(c.HTTP.TrustedProxies) != 1 || c.HTTP.TrustedProxies[0] != "10.42.0.0/16" {
				t.Fatalf("trusted_proxies = %v", c.HTTP.TrustedProxies)
			}
		}},
		{"acme, spam and alerts", []string{
			"--set", "acme.enabled=true",
			"--set", "acme.termsAgreed=true",
			"--set", "acme.domains={mx2.example.com}",
			"--set", "acme.email=ops@example.com",
			"--set", "spam.enabled=true",
			"--set", "spam.url=http://rspamd:11333",
			"--set", "alerts.enabled=true",
			"--set", "alerts.webhookURL=https://hooks.example.com/x",
		}, nil},
		{"extraConfig deep merge", []string{
			"--set", "extraConfig.smtp.max_recipients=50",
			"--set", "extraConfig.queue.retry_max=4h",
		}, nil},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"template", "t", chart}, tc.args...)
			out, err := exec.Command(helm, args...).CombinedOutput()
			if err != nil {
				t.Fatalf("helm template: %v\n%s", err, out)
			}

			m := configMapBlock.FindSubmatch(out)
			if m == nil {
				t.Fatal("the rendered manifest has no ConfigMap carrying xeronmx.yaml")
			}

			var lines []string
			for _, l := range strings.Split(string(m[1]), "\n") {
				lines = append(lines, strings.TrimPrefix(l, "    "))
			}
			rendered := strings.Join(lines, "\n")

			for name, value := range podEnv(string(out)) {
				t.Setenv(name, value)
			}

			path := filepath.Join(t.TempDir(), "xeronmx.yaml")
			if err := os.WriteFile(path, []byte(rendered), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("the chart produced a configuration the daemon rejects: %v\n\n%s", err, rendered)
			}
			if tc.check != nil {
				tc.check(t, &cfg)
			}
		})
	}
}

func podEnv(manifest string) map[string]string {
	const podName = "t-xeronmx-0"
	out := map[string]string{}

	for _, m := range envEntry.FindAllStringSubmatch(manifest, -1) {
		name, value := m[1], strings.Trim(m[2], `"`)
		out[name] = strings.ReplaceAll(value, "$(POD_NAME)", podName)
	}
	return out
}

var envEntry = regexp.MustCompile(`- name: (XERONMX_[A-Z_]+)
\s+value: (.+)`)

func TestHelmChartRendersIntegersAsIntegers(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	chart, err := filepath.Abs(filepath.Join("..", "..", "deploy", "helm", "xeronmx"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(chart, "Chart.yaml")); err != nil {
		t.Skipf("chart not found at %s", chart)
	}

	out, err := exec.Command(helm, "template", "t", chart).CombinedOutput()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "e+0") {
		t.Fatal("a value rendered in scientific notation; wrap it in int64 in the template")
	}
}
