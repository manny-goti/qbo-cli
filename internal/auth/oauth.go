package auth

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/voska/qbo-cli/internal/errfmt"
	"golang.org/x/oauth2"
)

type AuthResult struct {
	Token   *oauth2.Token
	RealmID string
}

func GenerateState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func GetAuthURL(clientID, clientSecret, redirectURL, state string) string {
	cfg := OAuthConfig(clientID, clientSecret, redirectURL)
	return cfg.AuthCodeURL(state, oauth2.AccessTypeOffline)
}

func ExchangeCode(ctx context.Context, clientID, clientSecret, redirectURL, code string) (*oauth2.Token, error) {
	cfg := OAuthConfig(clientID, clientSecret, redirectURL)
	token, err := cfg.Exchange(ctx, code)
	if err != nil {
		return nil, errfmt.Wrap(errfmt.ExitAuth, "token exchange failed", err)
	}
	return token, nil
}

func RefreshAccessToken(ctx context.Context, clientID, clientSecret string, token *oauth2.Token) (*oauth2.Token, error) {
	cfg := OAuthConfig(clientID, clientSecret, "")
	src := cfg.TokenSource(ctx, token)
	newToken, err := src.Token()
	if err != nil {
		return nil, errfmt.Wrap(errfmt.ExitAuth, "token refresh failed", err)
	}
	return newToken, nil
}

const DefaultCallbackPort = 8844

func DefaultRedirectURI() string {
	return fmt.Sprintf("http://localhost:%d/callback", DefaultCallbackPort)
}

func IsLocalRedirect(redirectURL string) bool {
	u, err := url.Parse(redirectURL)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func LoginInteractive(ctx context.Context, clientID, clientSecret, redirectURL string, forceManual bool) (*AuthResult, error) {
	if redirectURL == "" {
		redirectURL = DefaultRedirectURI()
	}

	if forceManual {
		return loginManual(ctx, clientID, clientSecret, redirectURL)
	}

	if IsLocalRedirect(redirectURL) {
		return loginLocal(ctx, clientID, clientSecret, redirectURL)
	}
	return loginManual(ctx, clientID, clientSecret, redirectURL)
}

func ParseCallbackURL(callbackURL, expectedState string) (string, string, error) {
	u, err := url.Parse(callbackURL)
	if err != nil {
		return "", "", errfmt.Wrap(errfmt.ExitAuth, "invalid callback URL", err)
	}

	q := u.Query()
	if expectedState != "" && q.Get("state") != expectedState {
		return "", "", errfmt.New(errfmt.ExitAuth, "state mismatch — possible CSRF attack or stale URL")
	}

	code := q.Get("code")
	realmID := q.Get("realmId")
	if code == "" || realmID == "" {
		return "", "", errfmt.New(errfmt.ExitAuth, "callback URL missing code or realmId parameters")
	}

	return code, realmID, nil
}

func loginLocal(ctx context.Context, clientID, clientSecret, redirectURL string) (*AuthResult, error) {
	addr, callbackPath, err := localRedirectConfig(redirectURL)
	if err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, errfmt.Wrap(errfmt.ExitError, fmt.Sprintf("cannot listen on %s — is another qbo login running?", addr), err)
	}

	cfg := OAuthConfig(clientID, clientSecret, redirectURL)
	state := GenerateState()

	resultCh := make(chan *AuthResult, 1)
	errCh := make(chan error, 1)

	mux := http.NewServeMux()
	mux.HandleFunc(callbackPath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state {
			errCh <- errfmt.New(errfmt.ExitAuth, "state mismatch")
			http.Error(w, "state mismatch", http.StatusBadRequest)
			return
		}
		code := r.URL.Query().Get("code")
		realmID := r.URL.Query().Get("realmId")
		if code == "" || realmID == "" {
			errCh <- errfmt.New(errfmt.ExitAuth, "missing code or realmId")
			http.Error(w, "missing parameters", http.StatusBadRequest)
			return
		}
		token, terr := cfg.Exchange(ctx, code)
		if terr != nil {
			errCh <- errfmt.Wrap(errfmt.ExitAuth, "token exchange failed", terr)
			http.Error(w, "exchange failed", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, "<html><body><h2>Authenticated!</h2><p>You can close this window.</p></body></html>")
		resultCh <- &AuthResult{Token: token, RealmID: realmID}
	})

	server := &http.Server{Handler: mux}
	go func() {
		if serr := server.Serve(listener); serr != http.ErrServerClosed {
			errCh <- serr
		}
	}()
	defer func() { _ = server.Close() }()

	authURL := cfg.AuthCodeURL(state, oauth2.AccessTypeOffline)
	fmt.Fprintf(os.Stderr, "Open this URL in your browser:\n\n  %s\n\n", authURL)
	openBrowser(authURL)

	select {
	case result := <-resultCh:
		return result, nil
	case err := <-errCh:
		return nil, err
	case <-ctx.Done():
		return nil, errfmt.New(errfmt.ExitAuth, "login timed out")
	}
}

func loginManual(ctx context.Context, clientID, clientSecret, redirectURL string) (*AuthResult, error) {
	cfg := OAuthConfig(clientID, clientSecret, redirectURL)
	state := GenerateState()

	authURL := cfg.AuthCodeURL(state, oauth2.AccessTypeOffline)
	fmt.Fprintf(os.Stderr, "Open this URL in your browser:\n\n  %s\n\n", authURL)
	fmt.Fprintf(os.Stderr, "After authorizing, paste the full callback URL here:\n")

	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return nil, errfmt.New(errfmt.ExitAuth, "no input received")
	}
	callbackURL := strings.TrimSpace(scanner.Text())
	if callbackURL == "" {
		return nil, errfmt.New(errfmt.ExitAuth, "empty callback URL")
	}

	code, realmID, err := ParseCallbackURL(callbackURL, state)
	if err != nil {
		return nil, err
	}

	token, err := cfg.Exchange(ctx, code)
	if err != nil {
		return nil, errfmt.Wrap(errfmt.ExitAuth, "token exchange failed", err)
	}

	return &AuthResult{Token: token, RealmID: realmID}, nil
}

func localRedirectConfig(redirectURL string) (string, string, error) {
	if redirectURL == "" {
		redirectURL = DefaultRedirectURI()
	}

	u, err := url.Parse(redirectURL)
	if err != nil {
		return "", "", errfmt.Wrap(errfmt.ExitAuth, "invalid redirect URI", err)
	}

	host := u.Hostname()
	switch host {
	case "", "localhost":
		host = "127.0.0.1"
	}

	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}

	path := u.Path
	if path == "" {
		path = "/"
	}

	return net.JoinHostPort(host, port), path, nil
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return
	}
	_ = cmd.Start()
}
