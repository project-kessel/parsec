package lua

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

func TestURLService_Encode(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "plain string",
			input: "hello",
			want:  "hello",
		},
		{
			name:  "spaces",
			input: "/C=US/ST=North Carolina",
			want:  "%2FC=US%2FST=North%20Carolina",
		},
		{
			name:  "special characters",
			input: "/C=US/ST=North Carolina/O=Red Hat, Inc./OU=Red Hat Network/CN=Red Hat Candlepin Authority/emailAddress=ca-support@redhat.com",
			want:  "%2FC=US%2FST=North%20Carolina%2FO=Red%20Hat%2C%20Inc.%2FOU=Red%20Hat%20Network%2FCN=Red%20Hat%20Candlepin%20Authority%2FemailAddress=ca-support@redhat.com",
		},
		{
			name:  "empty string",
			input: "",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			L := lua.NewState()
			defer L.Close()

			svc := NewURLService()
			svc.Register(L)

			err := L.DoString(`result = url.encode("` + tt.input + `")`)
			if err != nil {
				t.Fatalf("DoString() error: %v", err)
			}

			got := L.GetGlobal("result").String()
			if got != tt.want {
				t.Errorf("url.encode(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestURLService_PathEscape(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain", "alice", "alice"},
		{"email", "alice@example.com", "alice@example.com"},
		{"query and fragment", "x?y=1#z", "x%3Fy=1%23z"},
		{"space", "a b", "a%20b"},
		{"dots inside value", "a..b", "a..b"},
		{"leading dots", "..alice", "..alice"},
		{"three dots", "...", "..."},
		{"semicolon", "a;b", "a%3Bb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errMsg := runPathEscape(t, tt.input)
			if errMsg != "" {
				t.Fatalf("url.path_escape(%q) returned error %q", tt.input, errMsg)
			}
			if got != tt.want {
				t.Errorf("url.path_escape(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestURLService_PathEscapeRejectsUnsafeSegments(t *testing.T) {
	inputs := []string{
		"",
		".",
		"..",
		".;x",
		"..;x",
		"../admin",
		"a/b",
		"/admin",
		`..\admin`,
		`a\b`,
		"%2e%2e",
		"..%2Fadmin",
		"%252e",
		"a\x00b",
		"a\nb",
		"a\x7fb",
	}

	for _, in := range inputs {
		t.Run(in, func(t *testing.T) {
			got, errMsg := runPathEscape(t, in)
			if errMsg == "" {
				t.Fatalf("url.path_escape(%q) = %q, want (nil, error)", in, got)
			}
			if !strings.Contains(errMsg, ErrUnsafePathSegment.Error()) {
				t.Errorf("error = %q, want it to contain %q", errMsg, ErrUnsafePathSegment)
			}
		})
	}
}

// TestURLService_PathEscapeAgainstNormalizingUpstream sends requests built
// with url.path_escape to an upstream that percent-decodes and then
// normalizes the path, as some servers and proxies do. Hostile values must
// never reach a path outside /users/, and must not be sent at all.
func TestURLService_PathEscapeAgainstNormalizingUpstream(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decoded, err := url.PathUnescape(r.URL.EscapedPath())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		paths = append(paths, path.Clean(decoded))
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	svc, err := NewHTTPService(context.Background(), upstream.Client(), WithBaseURL(upstream.URL))
	if err != nil {
		t.Fatalf("NewHTTPService: %v", err)
	}

	script := `
		local segment, err = url.path_escape(input)
		if segment == nil then
			result = "rejected:" .. err
			return
		end
		local resp, herr = http.get("/users/" .. segment)
		if resp == nil then
			result = "err:" .. herr
		else
			result = "sent"
		end
	`

	run := func(t *testing.T, input string) string {
		t.Helper()
		L := NewSandboxedState()
		defer L.Close()
		NewURLService().Register(L)
		svc.Register(L)
		L.SetGlobal("input", lua.LString(input))
		if err := L.DoString(script); err != nil {
			t.Fatalf("script: %v", err)
		}
		return L.GetGlobal("result").String()
	}

	for _, in := range []string{"../admin", "..", "%2e%2e%2fadmin", `..\admin`, "..;/admin"} {
		t.Run("hostile "+in, func(t *testing.T) {
			if got := run(t, in); !strings.HasPrefix(got, "rejected:") {
				t.Errorf("result = %q, want rejected", got)
			}
		})
	}

	for _, in := range []string{"alice", "alice@example.com", "a b?c#d", "..alice"} {
		t.Run("benign "+in, func(t *testing.T) {
			if got := run(t, in); got != "sent" {
				t.Errorf("result = %q, want sent", got)
			}
		})
	}

	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 4 {
		t.Errorf("upstream received %d requests, want 4: %q", len(paths), paths)
	}
	for _, p := range paths {
		if path.Dir(p) != "/users" {
			t.Errorf("upstream normalized path %q escaped /users/", p)
		}
	}
}

func runPathEscape(t *testing.T, input string) (result, errMsg string) {
	t.Helper()
	L := lua.NewState()
	defer L.Close()
	NewURLService().Register(L)

	L.SetGlobal("input", lua.LString(input))
	if err := L.DoString(`result, err_msg = url.path_escape(input)`); err != nil {
		t.Fatalf("DoString() error: %v", err)
	}
	if v := L.GetGlobal("err_msg"); v != lua.LNil {
		return "", v.String()
	}
	return L.GetGlobal("result").String(), ""
}

// The docs use assert(url.path_escape(x)) as a short form: it must raise the
// rejection message, and pass the escaped value through otherwise.
func TestURLService_PathEscapeWithAssert(t *testing.T) {
	L := NewSandboxedState()
	defer L.Close()
	NewURLService().Register(L)

	if err := L.DoString(`result = "/users/" .. assert(url.path_escape("a b"))`); err != nil {
		t.Fatalf("benign value: %v", err)
	}
	if got := L.GetGlobal("result").String(); got != "/users/a%20b" {
		t.Errorf("result = %q, want /users/a%%20b", got)
	}

	err := L.DoString(`result = "/users/" .. assert(url.path_escape("../admin"))`)
	if err == nil || !strings.Contains(err.Error(), ErrUnsafePathSegment.Error()) {
		t.Errorf("hostile value error = %v, want %q", err, ErrUnsafePathSegment)
	}
}
