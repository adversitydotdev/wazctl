package actions

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

func configFor(t *testing.T, srv *httptest.Server) configurations.WazuhCtlConfig {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	var c configurations.WazuhCtlConfig
	c.WazuhInstanceConfigurations.Protocol = u.Scheme
	c.WazuhInstanceConfigurations.Endpoint = u.Hostname()
	c.WazuhInstanceConfigurations.Port = u.Port()
	c.WazuhInstanceConfigurations.WuiUsername = "wui"
	c.WazuhInstanceConfigurations.WuiPassword = "pw"
	return c
}

func TestAuthSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "wui" || pass != "pw" {
			t.Errorf("unexpected basic auth: %q %q %v", user, pass, ok)
		}
		w.Write([]byte(`{"data":{"token":" abc.def.ghi\n"},"error":0}`))
	}))
	defer srv.Close()

	token, err := AuthWithUsernameAndPassword(configFor(t, srv))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "abc.def.ghi" {
		t.Fatalf("token = %q", token)
	}
}

func TestAuthUnauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"title":"Unauthorized"}`))
	}))
	defer srv.Close()

	_, err := AuthWithUsernameAndPassword(configFor(t, srv))
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
}

func TestAuthEmptyToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{},"error":0}`))
	}))
	defer srv.Close()

	if _, err := AuthWithUsernameAndPassword(configFor(t, srv)); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestAuthTLSVerifyHonored(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"token":"t"}}`))
	}))
	defer srv.Close()

	c := configFor(t, srv)
	if _, err := AuthWithUsernameAndPassword(c); err == nil {
		t.Fatal("expected cert verification failure with skipTlsVerify=false")
	}

	c.WazuhInstanceConfigurations.SkipTlsVerify = true
	if _, err := AuthWithUsernameAndPassword(c); err != nil {
		t.Fatalf("expected success with skipTlsVerify=true: %v", err)
	}
}
