package auth

import (
	"testing"

	"github.com/99designs/keyring"
)

func TestParseBackendName(t *testing.T) {
	backend, ok := parseBackendName("secret-service")
	if !ok {
		t.Fatal("expected secret-service to parse")
	}
	if backend != keyring.SecretServiceBackend {
		t.Fatalf("backend = %q, want %q", backend, keyring.SecretServiceBackend)
	}
}

func TestConfiguredBackendsFromEnv(t *testing.T) {
	t.Setenv("QBO_KEYRING_BACKEND", "file,secret-service")
	backends := configuredBackends()

	if len(backends) != 2 {
		t.Fatalf("len(backends) = %d, want %d", len(backends), 2)
	}
	if backends[0] != keyring.FileBackend {
		t.Fatalf("backends[0] = %q, want %q", backends[0], keyring.FileBackend)
	}
	if backends[1] != keyring.SecretServiceBackend {
		t.Fatalf("backends[1] = %q, want %q", backends[1], keyring.SecretServiceBackend)
	}
}

func TestConfiguredBackendsInvalidEnvFallsBackToFile(t *testing.T) {
	t.Setenv("QBO_KEYRING_BACKEND", "bogus")
	backends := configuredBackends()

	if len(backends) != 1 {
		t.Fatalf("len(backends) = %d, want %d", len(backends), 1)
	}
	if backends[0] != keyring.FileBackend {
		t.Fatalf("backends[0] = %q, want %q", backends[0], keyring.FileBackend)
	}
}
