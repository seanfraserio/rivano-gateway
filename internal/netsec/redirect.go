package netsec

import (
	"errors"
	"net/http"
)

// RejectRedirect keeps operator-configured security endpoints at the exact
// configured URL. In particular, HTTPS validation must not be bypassed by a
// redirect to plaintext, and sensitive request bodies must not be replayed.
func RejectRedirect(_ *http.Request, _ []*http.Request) error {
	return errors.New("netsec: redirects are disabled for this endpoint")
}
