package panel

import (
	"context"
	"net/http/httptest"
	"testing"
)

// Cloudflare's visitors are on the internet: a home or loopback address in its header
// must not unlock what only devices at home may do.
func TestTunnelVisitorCannotClaimHome(t *testing.T) {
	a := &App{}
	for _, claim := range []string{"127.0.0.1", "192.168.1.20", "10.0.0.5", "::1", "fe80::1"} {
		r := httptest.NewRequest("GET", "/", nil)
		r = r.WithContext(context.WithValue(r.Context(), tunnelCtxKey{}, true))
		r.Header.Set("CF-Connecting-IP", claim)
		if got := a.clientIP(r); isPrivateIP(got) || got == claim {
			t.Errorf("claim %s believed: %s", claim, got)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), tunnelCtxKey{}, true))
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	if got := a.clientIP(r); got != "203.0.113.9" {
		t.Errorf("real visitor lost: %s", got)
	}
}

func TestPublicVisitor(t *testing.T) {
	for ip, want := range map[string]bool{"203.0.113.9": true, "2001:db8::1": true, "192.168.1.2": false, "172.16.0.1": false,
		"127.0.0.1": false, "::1": false, "fe80::1": false, "0.0.0.0": false, "100.64.0.1": false, "fd00::1": false, "x": false} {
		if publicVisitor(ip) != want {
			t.Errorf("%s: want %v", ip, want)
		}
	}
}

// Browsers drop tabs and newlines from addresses, so "/\t/evil" would become "//evil".
func TestSafeReturnRejectsControlCharacters(t *testing.T) {
	for _, p := range []string{"/\t/evil.example", "/\n/evil.example", "/\x00x", "//evil.example", "https://evil.example", "/\\evil.example"} {
		if got := safeReturn(p); got != "/" {
			t.Errorf("%q kept as %q", p, got)
		}
	}
	if got := safeReturn("/devices?tab=control"); got != "/devices?tab=control" {
		t.Errorf("ordinary path changed: %q", got)
	}
}
