package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
	"gopkg.in/yaml.v3"
)

// configGroup is the `mcpgw config ...` namespace — validate, show, init.
//
// `validate` is what `doctor` uses as its first step. `show` is the
// "what does the gateway actually see" introspection that lets operators
// catch unset defaults or env-var holes without booting the server. `init`
// writes a starter mcpgw.yaml so first-time users have a known-good baseline.
func configGroup() *command {
	g := &command{
		name:  "config",
		short: "validate, render, or scaffold config files",
	}
	g.addSub(&command{
		name:  "validate",
		short: "parse and validate a config file (no server start)",
		run:   runConfigValidate,
	})
	g.addSub(&command{
		name:  "show",
		short: "print effective config (defaults applied; secrets masked by default)",
		run:   runConfigShow,
	})
	g.addSub(&command{
		name:  "init",
		short: "write a starter mcpgw.yaml to stdout",
		run:   runConfigInit,
	})
	return g
}

func runConfigValidate(args []string) int {
	fs := silentFlagSet("config validate")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return reportErr("config validate", errUsage("%s", err))
	}
	configPath, err := resolveOptionalConfigPath(fs, *path)
	if err != nil {
		return reportErr("config validate", err)
	}
	if _, err := config.Load(configPath); err != nil {
		fmt.Fprintf(os.Stderr, "mcpgw config validate: %s\n", err.Error())
		return exitConfig
	}
	fmt.Printf("ok: %s parses and validates\n", configPath)
	return exitOK
}

func runConfigShow(args []string) int {
	fs := silentFlagSet("config show")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	unmask := fs.Bool("unmask", false, "do NOT mask secret-bearing fields (api-key hashes, env values). Off by default.")
	if err := fs.Parse(args); err != nil {
		return reportErr("config show", errUsage("%s", err))
	}
	configPath, err := resolveOptionalConfigPath(fs, *path)
	if err != nil {
		return reportErr("config show", err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcpgw config show: %s\n", err.Error())
		return exitConfig
	}
	rendered := *cfg
	if !*unmask {
		maskSecrets(&rendered)
	}
	enc := yaml.NewEncoder(os.Stdout)
	enc.SetIndent(2)
	defer enc.Close() //nolint:errcheck
	if err := enc.Encode(rendered); err != nil {
		return reportErr("config show", err)
	}
	return exitOK
}

func resolveOptionalConfigPath(fs *flag.FlagSet, path string) (string, error) {
	args := fs.Args()
	switch len(args) {
	case 0:
		return path, nil
	case 1:
		if flagWasSet(fs, "config") {
			return "", errUsage("pass config path either as --config or a positional argument, not both")
		}
		return args[0], nil
	default:
		return "", errUsage("expected at most one config path")
	}
}

// maskSecrets replaces secret-bearing fields with "<redacted>" so `config
// show` is safe to paste into a ticket or chat. The hashes themselves are not
// secrets (they're argon2id), but they're high-entropy noise that obscures
// readable output; masking by default produces cleaner diffs. Operators who
// need the real values can pass --unmask.
//
// URL userinfo is masked wherever a URL is operator-supplied: upstream,
// audit-sink, Redis, guardrail, and OTLP endpoints commonly embed a token or
// password (s3://key:secret@, redis://:password@, https://user:token@).
func maskSecrets(c *config.Config) {
	if c.SessionBindingKey != "" {
		c.SessionBindingKey = "<redacted>"
	}
	for i := range c.Auth.Keys {
		if c.Auth.Keys[i].Hash != "" {
			c.Auth.Keys[i].Hash = "<redacted>"
		}
	}
	for i := range c.Audit.Sinks {
		for k := range c.Audit.Sinks[i].Headers {
			c.Audit.Sinks[i].Headers[k] = "<redacted>"
		}
		c.Audit.Sinks[i].URL = maskURLUserinfo(c.Audit.Sinks[i].URL)
	}
	for i := range c.Upstreams {
		c.Upstreams[i].URL = maskURLUserinfo(c.Upstreams[i].URL)
	}
	c.RateLimitStore.URL = maskURLUserinfo(c.RateLimitStore.URL)
	c.Auth.OAuth.JWKSURL = maskURLUserinfo(c.Auth.OAuth.JWKSURL)
	for i := range c.Guardrails {
		c.Guardrails[i].URL = maskURLUserinfo(c.Guardrails[i].URL)
		for k := range c.Guardrails[i].Headers {
			c.Guardrails[i].Headers[k] = "<redacted>"
		}
	}
	c.Telemetry.Customer.Endpoint = maskURLUserinfo(c.Telemetry.Customer.Endpoint)
	c.Telemetry.Operator.Endpoint = maskURLUserinfo(c.Telemetry.Operator.Endpoint)
}

// isSensitiveQueryParam delegates to netsec.IsSensitiveQueryParam so `config
// show` redacts the same credential-bearing query keys (including hyphenated
// variants like api-key, access-token, jwt, bearer, pass, pwd, sas) as runtime
// URL sanitization.
func isSensitiveQueryParam(name string) bool {
	return netsec.IsSensitiveQueryParam(name)
}

// maskSensitiveQuery redacts the values of credential-bearing query parameters
// while preserving parameter order, names, and every non-sensitive value. It
// works on the raw query string so the rendered URL keeps its original
// encoding.
func maskSensitiveQuery(raw string) string {
	if raw == "" {
		return raw
	}
	parts := strings.Split(raw, "&")
	changed := false
	for i, part := range parts {
		name, _, ok := strings.Cut(part, "=")
		if !ok || name == "" {
			continue
		}
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			decoded = name
		}
		if !isSensitiveQueryParam(decoded) {
			continue
		}
		parts[i] = name + "=redacted"
		changed = true
	}
	if !changed {
		return raw
	}
	return strings.Join(parts, "&")
}

// maskURLUserinfo strips user:password (or bare token) userinfo and redacts
// credential-bearing query values from a URL, preserving scheme, host, path,
// and non-sensitive query parameters so the output still shows where the
// gateway connects. Credential-free values pass through unchanged.
func maskURLUserinfo(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	changed := false
	if u.User != nil {
		u.User = url.User("redacted")
		changed = true
	}
	if masked := maskSensitiveQuery(u.RawQuery); masked != u.RawQuery {
		u.RawQuery = masked
		changed = true
	}
	if !changed {
		return raw
	}
	return u.String()
}

const starterConfigYAML = `# Starter mcpgw configuration. Replace <…> values before using.
#
# Run 'mcpgw config validate --config=mcpgw.yaml' to check for errors,
# then 'mcpgw doctor --config=mcpgw.yaml' for a full preflight.

listen: "127.0.0.1:7332"



# At least one upstream is required. Add more entries for multi-server
# routing — see 'mcpgw upstream list'.
upstreams:
  - name: fs
    url: http://localhost:8001

default_upstream: fs

# Auth is opt-in. Generate keys with 'mcpgw key generate'.
auth:
  enabled: false
  # keys:
  #   - id: example
  #     hash: $argon2id$…
  #     scopes: ["*"]

# mcpgw fails closed: omitting default_action means deny. This scaffold sets
# allow explicitly for development; switch to default_action: deny for
# production. See docs/how-to/enable-default-deny.md.
policy:
  default_action: allow
  rules: []

telemetry:
  customer:
    enabled: false
    endpoint: http://localhost:4318
    service_name: mcpgw
  operator:
    enabled: false

audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
  compress_rotated: true
  sinks: []
`

func runConfigInit(args []string) int {
	fs := silentFlagSet("config init")
	out := fs.String("out", "-", "output path; - for stdout")
	if err := fs.Parse(args); err != nil {
		return reportErr("config init", errUsage("%s", err))
	}
	if *out == "-" {
		if _, err := fmt.Fprint(os.Stdout, starterConfigYAML); err != nil {
			return reportErr("config init", err)
		}
		return exitOK
	}
	// Refuse to clobber an existing file (or follow a pre-existing symlink)
	// using atomic O_CREATE|O_EXCL — operators almost always mean "give me a
	// new file" with `config init`. 0o600 tightens perms by default to match
	// audit path conventions used elsewhere in the project.
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- operator-provided output path.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return reportErr("config init", errUsage("refusing to overwrite existing file %q (delete it first or pass --out=-)", *out))
		}
		return reportErr("config init", err)
	}
	if _, err := io.WriteString(f, starterConfigYAML); err != nil {
		_ = f.Close()
		_ = os.Remove(*out)
		return reportErr("config init", err)
	}
	if err := f.Close(); err != nil {
		return reportErr("config init", err)
	}
	fmt.Fprintf(os.Stderr, "wrote starter config to %s\n", *out)
	return exitOK
}
