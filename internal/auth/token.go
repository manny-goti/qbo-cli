package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/99designs/keyring"
	"github.com/voska/qbo-cli/internal/errfmt"
	"golang.org/x/oauth2"
)

const keyringService = "qbo-cli"

func tokenDir() string {
	if d := os.Getenv("QBO_CONFIG_DIR"); d != "" {
		return filepath.Join(d, "tokens")
	}
	home, err := os.UserConfigDir()
	if err != nil {
		home = os.TempDir()
	}
	return filepath.Join(home, "qbo", "tokens")
}

func openKeyring(backends ...keyring.BackendType) (keyring.Keyring, error) {
	dir := tokenDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, errfmt.Wrap(errfmt.ExitConfig, "cannot create token directory", err)
	}
	cfg := keyring.Config{
		ServiceName:                    keyringService,
		KeychainTrustApplication:       true,
		KeychainAccessibleWhenUnlocked: true,
		FileDir:                        dir,
		FilePasswordFunc:               func(_ string) (string, error) { return "", nil },
	}
	if len(backends) > 0 {
		cfg.AllowedBackends = backends
	}
	return keyring.Open(cfg)
}

func configuredBackends() []keyring.BackendType {
	value := strings.TrimSpace(os.Getenv("QBO_KEYRING_BACKEND"))
	if value == "" || strings.EqualFold(value, "auto") {
		switch runtime.GOOS {
		case "darwin":
			return []keyring.BackendType{keyring.KeychainBackend, keyring.FileBackend}
		case "windows":
			return []keyring.BackendType{keyring.WinCredBackend, keyring.FileBackend}
		default:
			return []keyring.BackendType{
				keyring.SecretServiceBackend,
				keyring.KWalletBackend,
				keyring.KeyCtlBackend,
				keyring.PassBackend,
				keyring.FileBackend,
			}
		}
	}

	parts := strings.Split(value, ",")
	backends := make([]keyring.BackendType, 0, len(parts))
	seen := map[keyring.BackendType]bool{}
	for _, part := range parts {
		backend, ok := parseBackendName(part)
		if !ok || seen[backend] {
			continue
		}
		backends = append(backends, backend)
		seen[backend] = true
	}
	if len(backends) == 0 {
		return []keyring.BackendType{keyring.FileBackend}
	}
	return backends
}

func parseBackendName(value string) (keyring.BackendType, bool) {
	switch strings.TrimSpace(strings.ToLower(value)) {
	case "file":
		return keyring.FileBackend, true
	case "keychain":
		return keyring.KeychainBackend, true
	case "wincred":
		return keyring.WinCredBackend, true
	case "secret-service", "secretservice":
		return keyring.SecretServiceBackend, true
	case "kwallet":
		return keyring.KWalletBackend, true
	case "keyctl":
		return keyring.KeyCtlBackend, true
	case "pass":
		return keyring.PassBackend, true
	default:
		return "", false
	}
}

func StoreToken(realmID string, token *oauth2.Token) error {
	data, err := json.Marshal(token)
	if err != nil {
		return errfmt.Wrap(errfmt.ExitError, "cannot marshal token", err)
	}

	var lastErr error
	for _, backend := range configuredBackends() {
		kr, err := openKeyring(backend)
		if err != nil {
			lastErr = err
			continue
		}
		if err := kr.Set(keyring.Item{Key: realmID, Data: data}); err != nil {
			lastErr = err
			continue
		}
		return nil
	}

	if lastErr != nil {
		return errfmt.Wrap(errfmt.ExitConfig, "cannot store token", lastErr)
	}
	return errfmt.New(errfmt.ExitConfig, "cannot store token")
}

func LoadToken(realmID string) (*oauth2.Token, error) {
	var lastErr error
	var opened bool
	for _, backend := range configuredBackends() {
		kr, err := openKeyring(backend)
		if err != nil {
			lastErr = err
			continue
		}
		opened = true

		item, err := kr.Get(realmID)
		if err != nil {
			if errors.Is(err, keyring.ErrKeyNotFound) {
				continue
			}
			lastErr = err
			continue
		}

		var token oauth2.Token
		if err := json.Unmarshal(item.Data, &token); err != nil {
			return nil, errfmt.Wrap(errfmt.ExitConfig, "corrupt token data", err)
		}
		return &token, nil
	}

	if !opened && lastErr != nil {
		return nil, errfmt.Wrap(errfmt.ExitConfig, "cannot open keyring", lastErr)
	}
	return nil, errfmt.Auth("not authenticated — run: qbo auth login")
}

func DeleteToken(realmID string) error {
	var removed bool
	var lastErr error
	for _, backend := range configuredBackends() {
		kr, err := openKeyring(backend)
		if err != nil {
			lastErr = err
			continue
		}
		err = kr.Remove(realmID)
		if err == nil {
			removed = true
			continue
		}
		if errors.Is(err, keyring.ErrKeyNotFound) {
			continue
		}
		lastErr = err
	}

	if removed || lastErr == nil {
		return nil
	}
	return errfmt.Wrap(errfmt.ExitConfig, "cannot remove token", lastErr)
}

func ListTokenKeys() ([]string, error) {
	keys := map[string]struct{}{}
	var lastErr error
	var opened bool
	for _, backend := range configuredBackends() {
		kr, err := openKeyring(backend)
		if err != nil {
			lastErr = err
			continue
		}
		opened = true
		backendKeys, err := kr.Keys()
		if err != nil {
			lastErr = err
			continue
		}
		for _, key := range backendKeys {
			keys[key] = struct{}{}
		}
	}

	if !opened && lastErr != nil {
		return nil, errfmt.Wrap(errfmt.ExitConfig, "cannot open keyring", lastErr)
	}

	out := make([]string, 0, len(keys))
	for key := range keys {
		out = append(out, key)
	}
	return out, nil
}

func IsTokenExpired(token *oauth2.Token) bool {
	return token.Expiry.Before(time.Now())
}
