package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestE2EEClientRequiresHTTPSAndRejectsRedirects(t *testing.T) {
	ctx := context.Background()
	c, err := New("http://secryn.example.test/api", "token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.E2EEState(ctx, "vault"); err == nil || !strings.Contains(err.Error(), "requires HTTPS") {
		t.Fatalf("an unsecured API URL returned %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.ContentLength != 0 {
			t.Errorf("encrypted vault fetch sent %s with length %d", r.Method, r.ContentLength)
		}
		if r.URL.Path != "/api/v2/vaults/vault/e2ee" {
			t.Errorf("followed redirect to %s", r.URL.Path)
			w.WriteHeader(http.StatusOK)
			return
		}
		if token := r.Header.Get("Authorization"); token != "Bearer token" {
			t.Errorf("unexpected bearer header %q", token)
		}
		http.Redirect(w, r, "/destination", http.StatusFound)
	}))
	defer server.Close()
	c, err = New(server.URL+"/api", "token", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.E2EEState(ctx, "vault")
	var redirect *APIError
	if !errors.As(err, &redirect) || redirect.StatusCode != http.StatusFound {
		t.Fatalf("expected a rejected redirect, got %v", err)
	}
}
