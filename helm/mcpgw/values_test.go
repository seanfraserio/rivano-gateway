package mcpgw

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestTerminationBudgetCoversAllShutdownPhases(t *testing.T) {
	body, err := os.ReadFile("values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Termination int `yaml:"terminationGracePeriodSeconds"`
		Shutdown    struct {
			Grace  string `yaml:"grace"`
			Window string `yaml:"drainSignalWindow"`
		} `yaml:"shutdown"`
	}
	if err := yaml.Unmarshal(body, &values); err != nil {
		t.Fatal(err)
	}
	grace, err := time.ParseDuration(values.Shutdown.Grace)
	if err != nil {
		t.Fatal(err)
	}
	window, err := time.ParseDuration(values.Shutdown.Window)
	if err != nil {
		t.Fatal(err)
	}
	need := grace + window + 30*time.Second + 5*time.Second
	if time.Duration(values.Termination)*time.Second < need {
		t.Fatalf("pod budget=%ds, need >= %v (HTTP + signal + audit cleanup + headroom)", values.Termination, need)
	}
}
func TestHelmRejectsInsufficientTerminationBudget(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm not installed")
	}
	for _, tc := range []struct {
		grace, window, budget string
		valid                 bool
	}{
		{"30s", "5s", "40", false}, {"1m", "2.5s", "97", false}, {"1m", "2.5s", "98", true}, {"30s", "0s", "65", true},
	} {
		t.Run(tc.grace+"/"+tc.budget, func(t *testing.T) {
			out, err := exec.Command("helm", "template", "test", ".", "--set", "security.allowUnauthenticated=true", "--set", "shutdown.grace="+tc.grace, "--set", "shutdown.drainSignalWindow="+tc.window, "--set", "terminationGracePeriodSeconds="+tc.budget).CombinedOutput()
			if tc.valid && err != nil {
				t.Fatalf("valid budget rejected: %s", out)
			}
			if !tc.valid && (err == nil || !strings.Contains(string(out), "terminationGracePeriodSeconds")) {
				t.Fatalf("insufficient budget not rejected: err=%v output=%s", err, out)
			}
		})
	}
}

func TestDefaultValuesAreSecureAndTrackCurrentRelease(t *testing.T) {
	chartBody, err := os.ReadFile(filepath.Join("Chart.yaml"))
	if err != nil {
		t.Fatalf("read chart: %v", err)
	}
	var chart map[string]any
	if err := yaml.Unmarshal(chartBody, &chart); err != nil {
		t.Fatalf("parse chart: %v", err)
	}
	// Bump with every release cut: the chart's default image tag falls back to
	// appVersion, so a stale value silently ships the previous gateway.
	const currentRelease = "0.9.0"
	if got := chart["appVersion"]; got != currentRelease {
		t.Fatalf("appVersion=%v, want current release %s", got, currentRelease)
	}

	body, err := os.ReadFile(filepath.Join("values.yaml"))
	if err != nil {
		t.Fatalf("read values: %v", err)
	}

	var values map[string]any
	if err := yaml.Unmarshal(body, &values); err != nil {
		t.Fatalf("parse values: %v", err)
	}

	security, ok := values["security"].(map[string]any)
	if !ok {
		t.Fatal("security.allowUnauthenticated must require an explicit opt-in")
	}
	if got, ok := security["allowUnauthenticated"].(bool); !ok || got {
		t.Fatalf("security.allowUnauthenticated=%v, want false", security["allowUnauthenticated"])
	}

	config, ok := values["config"].(map[string]any)
	if !ok {
		t.Fatal("config must be a mapping")
	}
	policy, ok := config["policy"].(map[string]any)
	if !ok {
		t.Fatal("config.policy must be a mapping")
	}
	if got := policy["default_action"]; got != "deny" {
		t.Fatalf("config.policy.default_action=%v, want deny", got)
	}

	inputRateLimit, ok := config["input_rate_limit"].(map[string]any)
	if !ok {
		t.Fatal("config.input_rate_limit must be enabled by default")
	}
	if got, ok := inputRateLimit["enabled"].(bool); !ok || !got {
		t.Fatalf("config.input_rate_limit.enabled=%v, want true", inputRateLimit["enabled"])
	}
	if got := inputRateLimit["requests_per_second"]; got != 20 {
		t.Fatalf("config.input_rate_limit.requests_per_second=%v, want 20", got)
	}
	if got := inputRateLimit["burst"]; got != 2 {
		t.Fatalf("config.input_rate_limit.burst=%v, want 2", got)
	}

	rateLimitStore, ok := values["rateLimitStore"].(map[string]any)
	if !ok {
		t.Fatal("rateLimitStore must be a mapping")
	}
	redis, ok := rateLimitStore["redis"].(map[string]any)
	if !ok {
		t.Fatal("rateLimitStore.redis must be a mapping")
	}
	if got, ok := redis["failOpen"].(bool); !ok || got {
		t.Fatalf("rateLimitStore.redis.failOpen=%v, want false", redis["failOpen"])
	}
}
