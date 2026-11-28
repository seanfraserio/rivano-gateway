package guardrail

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestGuardrailRejectsRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var hits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.Write([]byte(`{"action":"pass"}`)) }))
			defer target.Close()
			source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, status) }))
			defer source.Close()
			reg := registryFor(t, config.GuardrailEndpoint{Name: "g", URL: source.URL, Timeout: time.Second})
			if _, _, err := reg.Check(t.Context(), "g", testRequest("secret")); err == nil {
				t.Error("redirect accepted")
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("redirect destination received %d requests", n)
			}
		})
	}
}
