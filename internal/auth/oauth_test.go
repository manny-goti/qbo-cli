package auth

import "testing"

func TestParseCallbackURL(t *testing.T) {
	code, realmID, err := ParseCallbackURL(
		"https://example.com/callback?state=abc123&code=oauth-code&realmId=1234567890",
		"abc123",
	)
	if err != nil {
		t.Fatalf("ParseCallbackURL() error = %v", err)
	}
	if code != "oauth-code" {
		t.Fatalf("code = %q, want %q", code, "oauth-code")
	}
	if realmID != "1234567890" {
		t.Fatalf("realmID = %q, want %q", realmID, "1234567890")
	}
}

func TestParseCallbackURLWithoutExpectedState(t *testing.T) {
	code, realmID, err := ParseCallbackURL(
		"https://example.com/callback?code=oauth-code&realmId=1234567890",
		"",
	)
	if err != nil {
		t.Fatalf("ParseCallbackURL() error = %v", err)
	}
	if code != "oauth-code" || realmID != "1234567890" {
		t.Fatalf("unexpected values: code=%q realmID=%q", code, realmID)
	}
}

func TestParseCallbackURLStateMismatch(t *testing.T) {
	if _, _, err := ParseCallbackURL(
		"https://example.com/callback?state=wrong&code=oauth-code&realmId=1234567890",
		"expected",
	); err == nil {
		t.Fatal("expected error for mismatched state")
	}
}

func TestLocalRedirectConfigDefault(t *testing.T) {
	addr, path, err := localRedirectConfig(DefaultRedirectURI())
	if err != nil {
		t.Fatalf("localRedirectConfig() error = %v", err)
	}
	if addr != "127.0.0.1:8844" {
		t.Fatalf("addr = %q, want %q", addr, "127.0.0.1:8844")
	}
	if path != "/callback" {
		t.Fatalf("path = %q, want %q", path, "/callback")
	}
}

func TestLocalRedirectConfigCustomPortAndPath(t *testing.T) {
	addr, path, err := localRedirectConfig("http://localhost:9999/oauth/callback")
	if err != nil {
		t.Fatalf("localRedirectConfig() error = %v", err)
	}
	if addr != "127.0.0.1:9999" {
		t.Fatalf("addr = %q, want %q", addr, "127.0.0.1:9999")
	}
	if path != "/oauth/callback" {
		t.Fatalf("path = %q, want %q", path, "/oauth/callback")
	}
}
