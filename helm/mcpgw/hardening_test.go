package mcpgw

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testAuthHash is a syntactically valid Argon2id string; the chart never
// verifies hashes, it only requires that auth material exists.
const testAuthHash = "argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"

func helmBinary(t *testing.T) string {
	t.Helper()
	if helm := os.Getenv("HELM_BINARY"); helm != "" {
		return helm
	}
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm required for chart render regression")
	}
	return helm
}

func renderChart(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	args := append([]string{"template", "unit", "."}, extra...)
	out, err := exec.Command(helmBinary(t), args...).CombinedOutput()
	return string(out), err
}

func mustRender(t *testing.T, extra ...string) string {
	t.Helper()
	out, err := renderChart(t, extra...)
	if err != nil {
		t.Fatalf("render failed: %v\n%s", err, out)
	}
	return out
}

func mustFail(t *testing.T, want string, extra ...string) string {
	t.Helper()
	out, err := renderChart(t, extra...)
	if err == nil {
		t.Fatalf("render unexpectedly succeeded; wanted failure containing %q\n%s", want, out)
	}
	if !strings.Contains(out, want) {
		t.Fatalf("failure did not mention %q\n%s", want, out)
	}
	return out
}

func authArgs() []string {
	return []string{
		"--set", "config.auth.enabled=true",
		"--set", "config.auth.keys[0].id=test-key",
		"--set-string", "config.auth.keys[0].hash=" + testAuthHash,
	}
}

func withAuth(extra ...string) []string {
	return append(authArgs(), extra...)
}

func TestConfigIsDeliveredAsSecretNotConfigMap(t *testing.T) {
	out := mustRender(t, "--set", "security.allowUnauthenticated=true")
	if !strings.Contains(out, "kind: Secret") || !strings.Contains(out, "name: unit-mcpgw-config") {
		t.Fatalf("config Secret missing\n%s", out)
	}
	if strings.Contains(out, "kind: ConfigMap") {
		t.Fatal("chart still renders a ConfigMap; config must be Secret-backed")
	}
	if got := strings.Count(out, "defaultMode: 0440"); got < 1 {
		t.Fatalf("config Secret volumes need defaultMode 0440, got %d", got)
	}
	if !strings.Contains(out, "checksum/config:") {
		t.Fatal("managed config must roll pods when it changes")
	}
}

func TestExternalConfigSecretRequiresAcknowledgement(t *testing.T) {
	mustFail(t, "acknowledgeExternalConfig",
		"--set", "configSecret.existingSecret=prod-config")

	out := mustRender(t, withAuth(
		"--set", "configSecret.existingSecret=prod-config",
		"--set", "security.acknowledgeExternalConfig=true",
	)...)
	if !strings.Contains(out, "secretName: prod-config") {
		t.Fatalf("deployment does not reference the external config Secret\n%s", out)
	}
	if strings.Contains(out, "name: unit-mcpgw-config") {
		t.Fatal("chart rendered a config Secret even though one is managed externally")
	}
	if strings.Contains(out, "checksum/config:") {
		t.Fatal("chart cannot checksum an externally managed config Secret")
	}
}

func TestUnauthenticatedGatewayCannotBeExposed(t *testing.T) {
	exposed := []string{
		"--set", "security.allowUnauthenticated=true",
		"--set", "ingress.enabled=true",
		"--set", "ingress.className=nginx",
		"--set", "ingress.tls[0].hosts[0]=gw.example.com",
		"--set", "ingress.tls[0].secretName=gw-tls",
	}
	mustFail(t, "allowUnauthenticatedIngress", exposed...)

	mustFail(t, "allowUnauthenticatedIngress",
		"--set", "security.allowUnauthenticated=true",
		"--set", "service.type=LoadBalancer",
	)

	out := mustRender(t, append(exposed, "--set", "security.allowUnauthenticatedIngress=true")...)
	if !strings.Contains(out, "kind: Ingress") {
		t.Fatalf("acknowledged exposure did not render an Ingress\n%s", out)
	}
}

func TestIngressRequiresControllerAndTLS(t *testing.T) {
	mustFail(t, "ingress.className",
		withAuth("--set", "ingress.enabled=true",
			"--set", "ingress.tls[0].hosts[0]=gw.example.com",
			"--set", "ingress.tls[0].secretName=gw-tls")...)

	mustFail(t, "requires at least one ingress.tls",
		withAuth("--set", "ingress.enabled=true", "--set", "ingress.className=nginx")...)

	mustFail(t, "each ingress.tls entry needs secretName",
		withAuth("--set", "ingress.enabled=true",
			"--set", "ingress.className=nginx",
			"--set", "ingress.tls[0].hosts[0]=gw.example.com")...)

	if out := mustRender(t, withAuth(
		"--set", "ingress.enabled=true",
		"--set", "ingress.className=nginx",
		"--set", "ingress.allowDefaultCertificate=true",
		"--set", "ingress.tls[0].hosts[0]=gw.example.com")...); !strings.Contains(out, "kind: Ingress") {
		t.Fatalf("allowDefaultCertificate did not render the Ingress\n%s", out)
	}

	if out := mustRender(t, withAuth(
		"--set", "ingress.enabled=true",
		"--set", "ingress.className=nginx",
		"--set", "ingress.allowInsecure=true")...); !strings.Contains(out, "kind: Ingress") {
		t.Fatalf("allowInsecure did not render the Ingress\n%s", out)
	}
}

func TestIngressAndIngressRouteAreMutuallyExclusive(t *testing.T) {
	mustFail(t, "mutually exclusive", withAuth(
		"--set", "ingress.enabled=true",
		"--set", "ingress.className=nginx",
		"--set", "ingress.allowInsecure=true",
		"--set", "traefik.ingressRoute.enabled=true")...)
}

func TestTraefikRequiresExplicitCertificateSelection(t *testing.T) {
	mustFail(t, "explicit certificate",
		withAuth("--set", "traefik.ingressRoute.enabled=true")...)

	mustFail(t, "traefik.ingressRoute.tls.enabled=true",
		withAuth("--set", "traefik.ingressRoute.enabled=true",
			"--set", "traefik.ingressRoute.tls.enabled=false")...)

	out := mustRender(t, withAuth(
		"--set", "traefik.ingressRoute.enabled=true",
		"--set", "traefik.ingressRoute.tls.secretName=gw-tls")...)
	if !strings.Contains(out, `secretName: "gw-tls"`) {
		t.Fatalf("IngressRoute does not select the configured certificate\n%s", out)
	}

	if out := mustRender(t, withAuth(
		"--set", "traefik.ingressRoute.enabled=true",
		"--set", "traefik.ingressRoute.tls.certResolver=letsencrypt")...); !strings.Contains(out, `certResolver: "letsencrypt"`) {
		t.Fatalf("IngressRoute does not select the configured resolver\n%s", out)
	}

	if out := mustRender(t, withAuth(
		"--set", "traefik.ingressRoute.enabled=true",
		"--set", "traefik.ingressRoute.tls.enabled=false",
		"--set", "traefik.ingressRoute.tls.allowInsecure=true")...); !strings.Contains(out, "kind: IngressRoute") {
		t.Fatalf("allowInsecure did not render the IngressRoute\n%s", out)
	}
}

func TestRedisRequiresTLSAndCredentials(t *testing.T) {
	mustFail(t, "requires a password",
		withAuth("--set", "rateLimitStore.type=redis")...)

	mustFail(t, "requires TLS", withAuth(
		"--set", "rateLimitStore.type=redis",
		"--set", "rateLimitStore.redis.existingSecret=redis-auth",
		"--set", "rateLimitStore.redis.tls.enabled=false",
		"--set-string", "rateLimitStore.redis.url=redis://redis:6379/0")...)

	out := mustRender(t, withAuth(
		"--set", "rateLimitStore.type=redis",
		"--set", "rateLimitStore.redis.existingSecret=redis-auth")...)
	if !strings.Contains(out, "rediss://:${REDIS_PASSWORD}@redis:6379/0") {
		t.Fatalf("rediss URL missing from rendered config\n%s", out)
	}
	if !strings.Contains(out, "REDIS_PASSWORD") {
		t.Fatalf("redis password env var not injected from the Secret\n%s", out)
	}
	if !strings.Contains(out, "\n      tls:\n") {
		t.Fatalf("secure Redis config must render a tls block\n%s", out)
	}

	// Explicitly accepted private-network tradeoff: plaintext URL, no TLS block.
	if out := mustRender(t, withAuth(
		"--set", "rateLimitStore.type=redis",
		"--set", "rateLimitStore.redis.existingSecret=redis-auth",
		"--set", "rateLimitStore.redis.tls.enabled=false",
		"--set-string", "rateLimitStore.redis.url=redis://redis:6379/0",
		"--set", "rateLimitStore.redis.allowInsecure=true")...); strings.Contains(out, "\n      tls:\n") {
		t.Fatalf("insecure acknowledgement did not drop the TLS block\n%s", out)
	}
}

func TestImageSelectionSupportsDigestAndRejectsMalformed(t *testing.T) {
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	out := mustRender(t, "--set", "security.allowUnauthenticated=true", "--set", "image.digest="+digest)
	if !strings.Contains(out, "mcpgw@"+digest) {
		t.Fatalf("digest was not used to select the image\n%s", out)
	}
	mustFail(t, "image.digest",
		"--set", "security.allowUnauthenticated=true",
		"--set", "image.digest=sha256:abc")

	out = mustRender(t, "--set", "security.allowUnauthenticated=true")
	if !strings.Contains(out, "mcpgw:oss-local") {
		t.Fatalf("default image must select the locally built gateway\n%s", out)
	}
}

func TestNetworkPolicyIsOptionalAndRendersRules(t *testing.T) {
	out := mustRender(t, "--set", "security.allowUnauthenticated=true")
	if strings.Contains(out, "kind: NetworkPolicy") {
		t.Fatal("NetworkPolicy rendered while disabled")
	}

	out = mustRender(t, withAuth(
		"--set", "networkPolicy.enabled=true",
		"--set", "networkPolicy.ingress.from[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=traefik",
		"--set", "networkPolicy.egress.enabled=true",
		"--set", "rateLimitStore.type=redis",
		"--set", "rateLimitStore.redis.existingSecret=redis-auth")...)
	if !strings.Contains(out, "kind: NetworkPolicy") {
		t.Fatalf("NetworkPolicy not rendered\n%s", out)
	}
	if !strings.Contains(out, "- Egress") || !strings.Contains(out, "port: 6379") {
		t.Fatalf("egress policy missing DNS/Redis rules\n%s", out)
	}

	mustFail(t, "extraRules", withAuth(
		"--set", "networkPolicy.enabled=true",
		"--set", "networkPolicy.egress.extraRules[0].ports[0].port=443")...)

	mustFail(t, "ingress rules are set while", withAuth(
		"--set", "networkPolicy.ingress.from[0].ipBlock.cidr=10.0.0.0/8")...)
}

func TestMountPathsAndSecretKeysAreValidated(t *testing.T) {
	mustFail(t, "configFile.path", "--set", "security.allowUnauthenticated=true", "--set", "configFile.path=relative/mcpgw.yaml")
}

func TestDefaultValuesKeepSecurePosture(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(body, &values); err != nil {
		t.Fatal(err)
	}
	security := values["security"].(map[string]any)
	for _, key := range []string{"allowUnauthenticated", "allowUnauthenticatedIngress", "acknowledgeExternalConfig"} {
		if got, ok := security[key].(bool); !ok || got {
			t.Fatalf("security.%s=%v, want explicit false", key, security[key])
		}
	}
	image := values["image"].(map[string]any)
	if image["digest"] != "" {
		t.Fatalf("image.digest must default to empty (appVersion tag), got %v", image["digest"])
	}
	redis := values["rateLimitStore"].(map[string]any)["redis"].(map[string]any)
	if got, ok := redis["tls"].(map[string]any)["enabled"].(bool); !ok || !got {
		t.Fatal("rateLimitStore.redis.tls.enabled must default to true")
	}
	if got, ok := redis["allowInsecure"].(bool); !ok || got {
		t.Fatal("rateLimitStore.redis.allowInsecure must default to false")
	}
	if got, ok := values["networkPolicy"].(map[string]any)["enabled"].(bool); !ok || got {
		t.Fatal("networkPolicy.enabled must default to false (opt-in defense in depth)")
	}
}

func TestProbesUseHTTPSWhenTLSCertConfiguredAndAllowOverride(t *testing.T) {
	// Default (no TLS): probe scheme is omitted (Kubernetes defaults to HTTP).
	plain := mustRender(t, withAuth()...)
	if strings.Contains(plain, "scheme:") {
		t.Fatalf("plain HTTP deployment unexpectedly set probe scheme:\n%s", plain)
	}

	// TLS configured: both livenessProbe and readinessProbe switch to HTTPS.
	tlsOut := mustRender(t, withAuth(
		"--set", "config.tls.cert_file=/etc/mcpgw/tls.crt",
		"--set", "config.tls.key_file=/etc/mcpgw/tls.key",
	)...)
	if got := strings.Count(tlsOut, "scheme: HTTPS"); got != 2 {
		t.Fatalf("TLS deployment probe scheme: HTTPS count=%d, want 2\n%s", got, tlsOut)
	}

	// Explicit override via probes.scheme wins (e.g. external-secret TLS or HTTP override).
	overrideOut := mustRender(t, withAuth(
		"--set", "config.tls.cert_file=/etc/mcpgw/tls.crt",
		"--set", "config.tls.key_file=/etc/mcpgw/tls.key",
		"--set", "probes.scheme=HTTP",
	)...)
	if got := strings.Count(overrideOut, "scheme: HTTP"); got != 2 {
		t.Fatalf("probes.scheme override count=%d, want 2\n%s", got, overrideOut)
	}

	mustFail(t, "probes.scheme", withAuth("--set", "probes.scheme=GRPC")...)
}

func TestExtraEnvAndExtraEnvFromRenderInDeployment(t *testing.T) {
	out := mustRender(t, withAuth(
		"--set", "extraEnv[0].name=OTEL_EXPORTER_OTLP_HEADERS",
		"--set", "extraEnv[0].value=x-api-key=abc",
		"--set", "extraEnvFrom[0].secretRef.name=mcpgw-extra-env",
	)...)
	if !strings.Contains(out, "name: OTEL_EXPORTER_OTLP_HEADERS") || !strings.Contains(out, "name: mcpgw-extra-env") {
		t.Fatalf("extraEnv/extraEnvFrom missing from Deployment:\n%s", out)
	}
}

func TestNetworkPolicyEgressRedisToRendersPeers(t *testing.T) {
	out := mustRender(t, withAuth(
		"--set", "networkPolicy.enabled=true",
		"--set", "networkPolicy.egress.enabled=true",
		"--set", "rateLimitStore.type=redis",
		"--set", "rateLimitStore.redis.existingSecret=redis-auth",
		"--set", "networkPolicy.egress.redisTo[0].podSelector.matchLabels.app=redis",
	)...)
	if !strings.Contains(out, "app: redis") || !strings.Contains(out, "port: 6379") {
		t.Fatalf("redisTo peer missing from NetworkPolicy:\n%s", out)
	}
}

func TestServicePortAndTargetPortSplit(t *testing.T) {
	out := mustRender(t, withAuth(
		"--set", "service.port=443",
		"--set", "networkPolicy.enabled=true",
	)...)
	if !strings.Contains(out, "port: 443") {
		t.Fatalf("Service port 443 missing:\n%s", out)
	}
	if !strings.Contains(out, "containerPort: 7332") || !strings.Contains(out, "0.0.0.0:7332") || !strings.Contains(out, "port: 7332") {
		t.Fatalf("targetPort 7332 not used for containerPort/listen/NetworkPolicy:\n%s", out)
	}
}
