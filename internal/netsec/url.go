package netsec

import (
	"errors"
	"net/url"
	"strings"
)

var sensitiveQueryParams = map[string]bool{
	"access_token":     true,
	"token":            true,
	"id_token":         true,
	"refresh_token":    true,
	"api_key":          true,
	"apikey":           true,
	"key":              true,
	"secret":           true,
	"client_secret":    true,
	"password":         true,
	"passwd":           true,
	"pass":             true,
	"pwd":              true,
	"jwt":              true,
	"bearer":           true,
	"sas":              true,
	"sig":              true,
	"signature":        true,
	"auth":             true,
	"authorization":    true,
	"credential":       true,
	"credentials":      true,
	"x_amz_credential": true,
	"x_amz_signature":  true,
	"x_goog_signature": true,
}

// IsSensitiveQueryParam reports whether a URL query parameter name is likely
// to carry a credential or signature. Hyphens and underscores are treated
// equivalently so both "api_key" and "api-key" match.
func IsSensitiveQueryParam(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
	if sensitiveQueryParams[n] {
		return true
	}
	for _, suffix := range []string{"_token", "_secret", "_password", "_pass", "_pwd", "_key", "_sig", "_signature", "_auth", "_jwt"} {
		if strings.HasSuffix(n, suffix) {
			return true
		}
	}
	return false
}

// RedactURL strips userinfo credentials and masks sensitive query parameter
// values in rawURL while preserving scheme, host, path, and non-sensitive
// query parameters. If rawURL cannot be parsed, it returns "<invalid-url>".
func RedactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword("REDACTED", "REDACTED")
		} else {
			u.User = url.User("REDACTED")
		}
	}
	if u.RawQuery != "" {
		u.RawQuery = maskRawQuery(u.RawQuery)
	}
	return u.String()
}

func maskRawQuery(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	changed := false
	for i, part := range parts {
		if part == "" {
			continue
		}
		k, _, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(k)
		if err != nil {
			decodedKey = k
		}
		if IsSensitiveQueryParam(decodedKey) {
			if hasEq {
				parts[i] = k + "=REDACTED"
			} else {
				parts[i] = k
			}
			changed = true
		}
	}
	if !changed {
		return rawQuery
	}
	return strings.Join(parts, "&")
}

// SanitizeURLError returns an error safe for logs and client diagnostics by
// redacting any *url.Error URL in the error chain (stripping userinfo and
// sensitive query parameters). Non-URL errors are returned unchanged.
func SanitizeURLError(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return &url.Error{
			Op:  ue.Op,
			URL: RedactURL(ue.URL),
			Err: SanitizeURLError(ue.Err),
		}
	}
	return err
}
