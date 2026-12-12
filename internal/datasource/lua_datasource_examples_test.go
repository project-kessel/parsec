package datasource

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/project-kessel/parsec/internal/claims"
	"github.com/project-kessel/parsec/internal/httpclient"
	luaservices "github.com/project-kessel/parsec/internal/lua"
	"github.com/project-kessel/parsec/internal/service"
	"github.com/project-kessel/parsec/internal/trust"
)

// TestLuaDataSource_ShippedExamplesRunInSandbox loads every example script and
// runs it end to end against a base_url client. It guards against examples
// relying on libraries the sandbox removes (os, io, ...), checks subjects are
// escaped, and checks a traversal subject never reaches the upstream.
func TestLuaDataSource_ShippedExamplesRunInSandbox(t *testing.T) {
	const subject = "alice smith?x"
	const wantEscaped = "alice%20smith%3Fx"
	const hostileSubject = "../admin"

	tests := []struct {
		file     string
		wantPath string
	}{
		{file: "user_data.lua", wantPath: "/users/" + wantEscaped},
		{file: "regional_data.lua", wantPath: "/us-east-1/users/" + wantEscaped},
		{file: "multi_source.lua", wantPath: "/users/" + wantEscaped},
	}

	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			var paths []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.EscapedPath())
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"id": "u1"})
			}))
			defer server.Close()

			script, err := os.ReadFile(filepath.Join("examples", tt.file))
			if err != nil {
				t.Fatalf("read example: %v", err)
			}

			ds, err := NewCacheableLuaDataSource(CacheableLuaDataSourceConfig{
				Name:         tt.file,
				Script:       string(script),
				ConfigSource: luaservices.NewMapConfigSource(map[string]any{}),
				HTTP:         httpclient.LuaClient{Client: server.Client(), BaseURL: server.URL},
			})
			if err != nil {
				t.Fatalf("NewCacheableLuaDataSource: %v", err)
			}

			fetch := func(sub string) (*service.DataSourceResult, error) {
				return ds.Fetch(context.Background(), &service.DataSourceInput{
					Subject: &trust.Result{
						Subject: sub,
						Issuer:  "https://issuer.example",
						Claims:  claims.Claims{"user_type": "standard"},
					},
				})
			}

			result, err := fetch(subject)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if result == nil {
				t.Fatal("Fetch returned nil result")
			}
			if len(paths) != 1 || paths[0] != tt.wantPath {
				t.Errorf("request paths = %q, want [%q]", paths, tt.wantPath)
			}

			// Scripts may return nil or raise an error; either way, no request.
			paths = nil
			if result, err := fetch(hostileSubject); err == nil && result != nil {
				t.Errorf("Fetch(%q) returned data, want nil or error", hostileSubject)
			}
			if len(paths) != 0 {
				t.Errorf("hostile subject reached upstream: %q", paths)
			}
		})
	}
}
