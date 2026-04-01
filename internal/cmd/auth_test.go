package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/voska/qbo-cli/internal/config"
	"github.com/voska/qbo-cli/internal/errfmt"
)

func TestResolveExchangeRedirectURIDerivesFromCallbackURL(t *testing.T) {
	got, err := resolveExchangeRedirectURI("", &config.Config{}, "https://example.com/callback?code=abc&realmId=123")
	if err != nil {
		t.Fatalf("resolveExchangeRedirectURI() error = %v", err)
	}
	if got != "https://example.com/callback" {
		t.Fatalf("got %q, want %q", got, "https://example.com/callback")
	}
}

func TestParseImportedTokenExpiryDefault(t *testing.T) {
	start := time.Now()
	expiry, assumed, err := parseImportedTokenExpiry("")
	if err != nil {
		t.Fatalf("parseImportedTokenExpiry() error = %v", err)
	}
	if !assumed {
		t.Fatal("expected assumed=true for empty value")
	}
	if expiry.Before(start.Add(54*time.Minute)) || expiry.After(start.Add(56*time.Minute)) {
		t.Fatalf("expiry = %s, want about 55 minutes from now", expiry)
	}
}

func TestParseImportedTokenExpiryDuration(t *testing.T) {
	start := time.Now()
	expiry, assumed, err := parseImportedTokenExpiry("30m")
	if err != nil {
		t.Fatalf("parseImportedTokenExpiry() error = %v", err)
	}
	if assumed {
		t.Fatal("expected assumed=false for explicit duration")
	}
	if expiry.Before(start.Add(29*time.Minute)) || expiry.After(start.Add(31*time.Minute)) {
		t.Fatalf("expiry = %s, want about 30 minutes from now", expiry)
	}
}

func TestResolveImportedTokenExpiryFromPayload(t *testing.T) {
	start := time.Now()
	expiry, assumed, err := resolveImportedTokenExpiry("", importedTokenPayload{ExpiresInSeconds: 3600})
	if err != nil {
		t.Fatalf("resolveImportedTokenExpiry() error = %v", err)
	}
	if assumed {
		t.Fatal("expected assumed=false when expires_in is provided")
	}
	if expiry.Before(start.Add(59*time.Minute)) || expiry.After(start.Add(61*time.Minute)) {
		t.Fatalf("expiry = %s, want about 60 minutes from now", expiry)
	}
}

func TestParseImportedTokenPayloadSnakeCase(t *testing.T) {
	payload, err := parseImportedTokenPayload(`{"realm_id":"123","access_token":"access","refresh_token":"refresh","token_type":"bearer","expires_in":3600}`)
	if err != nil {
		t.Fatalf("parseImportedTokenPayload() error = %v", err)
	}
	if payload.RealmID != "123" {
		t.Fatalf("realmID = %q, want %q", payload.RealmID, "123")
	}
	if payload.AccessToken != "access" || payload.RefreshToken != "refresh" {
		t.Fatalf("unexpected token values: %#v", payload)
	}
	if payload.TokenType != "bearer" {
		t.Fatalf("tokenType = %q, want %q", payload.TokenType, "bearer")
	}
	if payload.ExpiresInSeconds != 3600 {
		t.Fatalf("expiresInSeconds = %d, want %d", payload.ExpiresInSeconds, 3600)
	}
}

func TestParseImportedTokenPayloadCamelCase(t *testing.T) {
	payload, err := parseImportedTokenPayload(`{"realmId":"123","accessToken":"access","refreshToken":"refresh","tokenType":"Bearer","expiresIn":"1800"}`)
	if err != nil {
		t.Fatalf("parseImportedTokenPayload() error = %v", err)
	}
	if payload.RealmID != "123" {
		t.Fatalf("realmID = %q, want %q", payload.RealmID, "123")
	}
	if payload.AccessToken != "access" || payload.RefreshToken != "refresh" {
		t.Fatalf("unexpected token values: %#v", payload)
	}
	if payload.TokenType != "Bearer" {
		t.Fatalf("tokenType = %q, want %q", payload.TokenType, "Bearer")
	}
	if payload.ExpiresInSeconds != 1800 {
		t.Fatalf("expiresInSeconds = %d, want %d", payload.ExpiresInSeconds, 1800)
	}
}

func TestParseImportedTokenPayloadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	if err := os.WriteFile(path, []byte(`{"access_token":"access"}`), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	payload, err := parseImportedTokenPayload("@" + path)
	if err != nil {
		t.Fatalf("parseImportedTokenPayload() error = %v", err)
	}
	if payload.AccessToken != "access" {
		t.Fatalf("accessToken = %q, want %q", payload.AccessToken, "access")
	}
}

func TestAuthLoginManualTokenConflicts(t *testing.T) {
	err := (&AuthLoginCmd{Manual: true, ManualTokens: true}).Run(&Globals{})
	if err == nil {
		t.Fatal("expected error")
	}

	var coded *errfmt.Error
	if !errors.As(err, &coded) {
		t.Fatalf("expected errfmt.Error, got %T", err)
	}
	if coded.Code != errfmt.ExitUsage {
		t.Fatalf("code = %d, want %d", coded.Code, errfmt.ExitUsage)
	}
}

func TestAuthLoginManualTokensIgnoresRedirectURI(t *testing.T) {
	err := (&AuthLoginCmd{ManualTokens: true, RedirectURI: "https://example.com/callback"}).Run(&Globals{
		CLI: &CLI{NoInput: true},
	})
	if err == nil {
		t.Fatal("expected error")
	}

	var coded *errfmt.Error
	if !errors.As(err, &coded) {
		t.Fatalf("expected errfmt.Error, got %T", err)
	}
	if coded.Code != errfmt.ExitUsage {
		t.Fatalf("code = %d, want %d", coded.Code, errfmt.ExitUsage)
	}
	if coded.Message != "--manual-tokens cannot be used with --no-input" {
		t.Fatalf("message = %q, want %q", coded.Message, "--manual-tokens cannot be used with --no-input")
	}
}
