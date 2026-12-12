package lua

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	lua "github.com/yuin/gopher-lua"
)

// ErrUnsafePathSegment is returned (as the Lua error string) by
// url.path_escape when a value cannot be placed in a single path segment
// without risking path traversal on the upstream server.
var ErrUnsafePathSegment = errors.New("unsafe path segment")

// URLService provides URL encoding/decoding functionality to Lua scripts
type URLService struct{}

// NewURLService creates a new URL service
func NewURLService() *URLService {
	return &URLService{}
}

// Register adds the URL service to the Lua state
// Usage in Lua:
//
//	local encoded = url.encode("/C=US/ST=North Carolina")
//	local segment, err = url.path_escape(input.subject.subject)
//	if segment == nil then error(err) end
//	local path = "/users/" .. segment
func (s *URLService) Register(L *lua.LState) {
	mod := L.NewTable()
	L.SetField(mod, "encode", L.NewFunction(s.luaURLEncode))
	L.SetField(mod, "path_escape", L.NewFunction(s.luaPathEscape))
	L.SetGlobal("url", mod)
}

func (s *URLService) luaURLEncode(L *lua.LState) int {
	value := L.CheckString(1)
	L.Push(lua.LString(url.PathEscape(value)))
	return 1
}

// luaPathEscape returns the escaped segment, or (nil, error) when the value
// is rejected by [PathSegmentEscape].
func (s *URLService) luaPathEscape(L *lua.LState) int {
	value := L.CheckString(1)
	escaped, err := PathSegmentEscape(value)
	if err != nil {
		return pushError(L, err.Error())
	}
	L.Push(lua.LString(escaped))
	return 1
}

// PathSegmentEscape validates value as a single URL path segment and then
// escapes it with [url.PathEscape].
//
// Escaping alone does not prevent path traversal (CWE-22): percent-encoding is
// reversible, and an upstream server or proxy that decodes and normalizes the
// path can turn "/users/..%2Fadmin" back into "/admin". So values that could
// address a different path after decoding are rejected rather than escaped:
//
//   - the empty string (would address the parent collection)
//   - path separators "/" and "\"
//   - the dot segments "." and "..", including with a ";" path parameter
//     ("..;x"), which some servers also treat as a dot segment
//   - "%", so already-encoded input cannot be decoded twice into the above
//   - ASCII control characters, which upstreams may truncate or strip
func PathSegmentEscape(value string) (string, error) {
	if err := validatePathSegment(value); err != nil {
		return "", err
	}
	return url.PathEscape(value), nil
}

func validatePathSegment(value string) error {
	if value == "" {
		return fmt.Errorf("%w: value is empty", ErrUnsafePathSegment)
	}
	if i := strings.IndexFunc(value, func(r rune) bool {
		return r == '/' || r == '\\' || r == '%' || r < 0x20 || r == 0x7f
	}); i >= 0 {
		return fmt.Errorf("%w: character %q is not allowed", ErrUnsafePathSegment, value[i])
	}
	if base, _, _ := strings.Cut(value, ";"); base == "." || base == ".." {
		return fmt.Errorf("%w: dot segment is not allowed", ErrUnsafePathSegment)
	}
	return nil
}
