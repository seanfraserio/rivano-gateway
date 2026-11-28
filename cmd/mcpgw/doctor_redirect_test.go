package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestGuardrailProbeRejectsRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	client, err := guardrailProbeClient(config.GuardrailEndpoint{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(source.URL)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Error("doctor followed redirect")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("redirect target contacted %d times", n)
	}
}
