package opensearch

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/adversitydotdev/wazctl/models/configurations"
)

func TestNewClientConfigValidation(t *testing.T) {
	valid := func() *configurations.WazuhCtlConfig {
		return &configurations.WazuhCtlConfig{
			IndexerInstanceConfiguration: configurations.IndexerInstanceConfiguration{
				Endpoint:        "indexer.local",
				Port:            "9200",
				Protocol:        "https",
				IndexerUsername: "admin",
				IndexerPassword: "secret",
				SkipTlsVerify:   true,
			},
		}
	}

	t.Run("nil config", func(t *testing.T) {
		if _, err := NewClientConfig(nil, 0, nil); err == nil {
			t.Fatal("expected error for nil config")
		}
	})

	t.Run("missing endpoint", func(t *testing.T) {
		c := valid()
		c.IndexerInstanceConfiguration.Endpoint = ""
		if _, err := NewClientConfig(c, 0, nil); err == nil {
			t.Fatal("expected error for empty endpoint")
		}
	})

	t.Run("invalid protocol", func(t *testing.T) {
		c := valid()
		c.IndexerInstanceConfiguration.Protocol = "ftp"
		if _, err := NewClientConfig(c, 0, nil); err == nil {
			t.Fatal("expected error for invalid protocol")
		}
	})

	t.Run("missing port", func(t *testing.T) {
		c := valid()
		c.IndexerInstanceConfiguration.Port = ""
		if _, err := NewClientConfig(c, 0, nil); err == nil {
			t.Fatal("expected error for empty port")
		}
	})

	t.Run("valid config sets timeout and TLS", func(t *testing.T) {
		got, err := NewClientConfig(valid(), 15*time.Second, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Address != "https://indexer.local:9200" {
			t.Errorf("Address = %q", got.Address)
		}
		if got.Client.Timeout != 15*time.Second {
			t.Errorf("Timeout = %v, want 15s", got.Client.Timeout)
		}
		tr, ok := got.Client.Transport.(*http.Transport)
		if !ok || !tr.TLSClientConfig.InsecureSkipVerify {
			t.Errorf("expected InsecureSkipVerify=true")
		}
	})
}

func TestNewRequest(t *testing.T) {
	cfg := &IndexerClientConfig{
		Address:  "https://indexer.local:9200",
		Username: "admin",
		Password: "secret",
	}
	req, err := cfg.NewRequest(context.Background(), http.MethodPut, cfg.Address+"/"+InternalUsersEndpoint+"/alice", NewUserPayload{
		Password:     "pw",
		BackendRoles: []string{"all_access"},
	})
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	user, pass, ok := req.BasicAuth()
	if !ok || user != "admin" || pass != "secret" {
		t.Fatalf("unexpected basic auth: %q %q %v", user, pass, ok)
	}
	if ct := req.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"backend_roles":["all_access"]`) {
		t.Fatalf("unexpected body: %s", body)
	}
}
