package cmd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/voska/qbo-cli/internal/auth"
	"github.com/voska/qbo-cli/internal/config"
	"github.com/voska/qbo-cli/internal/errfmt"
	"github.com/voska/qbo-cli/internal/output"
	"golang.org/x/oauth2"
	"golang.org/x/term"
)

type AuthCmd struct {
	Login        AuthLoginCmd        `cmd:"" help:"Authenticate with QuickBooks Online."`
	ExchangeCode AuthExchangeCodeCmd `cmd:"" name:"exchange-code" help:"Exchange a pasted authorization code or callback URL."`
	Import       AuthImportCmd       `cmd:"" help:"Store access and refresh tokens manually."`
	Logout       AuthLogoutCmd       `cmd:"" help:"Remove stored credentials."`
	Status       AuthStatusCmd       `cmd:"" help:"Show current auth status."`
	Refresh      AuthRefreshCmd      `cmd:"" help:"Force token refresh."`
}

type AuthLoginCmd struct {
	Manual       bool   `help:"Print the auth URL and prompt for a pasted callback URL instead of starting a local callback server."`
	ManualTokens bool   `name:"manual-tokens" help:"Prompt for access/refresh tokens instead of starting browser OAuth."`
	RedirectURI  string `name:"redirect-uri" help:"OAuth redirect URI. Required for production (non-localhost). Set via flag, QBO_REDIRECT_URI, or config." env:"QBO_REDIRECT_URI"`
}

func (c *AuthLoginCmd) Run(g *Globals) error {
	if c.ManualTokens {
		if c.Manual {
			return errfmt.Usage("use either --manual or --manual-tokens, not both")
		}
		return runManualTokenLogin(g)
	}

	clientID := g.Config.ResolveClientID()
	clientSecret := g.Config.ResolveClientSecret()
	if clientID == "" || clientSecret == "" {
		return errfmt.Config("set QBO_CLIENT_ID and QBO_CLIENT_SECRET before logging in")
	}

	redirectURI := c.RedirectURI
	if redirectURI == "" {
		redirectURI = g.Config.ResolveRedirectURI()
	}
	if redirectURI == "" {
		redirectURI = auth.DefaultRedirectURI()
	}

	if g.CLI.DryRun {
		url := auth.GetAuthURL(clientID, clientSecret, redirectURI, "STATE")
		output.Hint("[dry-run] would open: %s", url)
		return nil
	}

	if g.CLI.NoInput && (c.Manual || !auth.IsLocalRedirect(redirectURI)) {
		state := auth.GenerateState()
		url := auth.GetAuthURL(clientID, clientSecret, redirectURI, state)
		output.Hint("open this URL in a browser:\n\n  %s\n", url)
		output.Hint("after authorizing, run: qbo auth exchange-code --callback-url '<callback-url>' --state %s", state)
		return errfmt.New(errfmt.ExitAuth, "manual login requires pasted callback input; rerun without --no-input or complete the exchange separately")
	}

	result, err := auth.LoginInteractive(g.Ctx, clientID, clientSecret, redirectURI, c.Manual)
	if err != nil {
		return err
	}

	if err := saveAuthSession(g, result.RealmID, "", result.Token); err != nil {
		return err
	}

	output.Success("authenticated for company %s", result.RealmID)
	return nil
}

func runManualTokenLogin(g *Globals) error {
	if g.CLI.NoInput {
		return errfmt.Usage("--manual-tokens cannot be used with --no-input")
	}

	realmID := strings.TrimSpace(g.CLI.CompanyID)
	var err error
	if realmID == "" {
		realmID, err = promptLine("Enter realm ID: ")
		if err != nil {
			return err
		}
	}

	accessToken, err := promptSecret("Enter access token: ")
	if err != nil {
		return err
	}

	refreshToken, err := promptSecret("Refresh token (optional but recommended): ")
	if err != nil {
		return err
	}

	expiresAt, err := promptLine("Access token expiry (optional; RFC3339 or duration like 55m, default 55m): ")
	if err != nil {
		return err
	}

	companyName, err := promptLine("Company name (optional): ")
	if err != nil {
		return err
	}

	return (&AuthImportCmd{
		RealmID:      realmID,
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		ExpiresAt:    expiresAt,
		CompanyName:  companyName,
	}).Run(g)
}

type AuthExchangeCodeCmd struct {
	CallbackURL string `name:"callback-url" help:"Full callback URL that includes code and realmId."`
	Code        string `help:"Authorization code to exchange manually."`
	RealmID     string `name:"realm-id" help:"Realm ID/company ID associated with the authorization code."`
	RedirectURI string `name:"redirect-uri" help:"Exact redirect URI used when the code was issued. Set via flag, QBO_REDIRECT_URI, or config." env:"QBO_REDIRECT_URI"`
	State       string `help:"Expected OAuth state. Optional when the code was obtained outside qbo auth login."`
}

func (c *AuthExchangeCodeCmd) Run(g *Globals) error {
	clientID := g.Config.ResolveClientID()
	clientSecret := g.Config.ResolveClientSecret()
	if clientID == "" || clientSecret == "" {
		return errfmt.Config("set QBO_CLIENT_ID and QBO_CLIENT_SECRET before exchanging a code")
	}

	callbackURL := strings.TrimSpace(c.CallbackURL)
	code := strings.TrimSpace(c.Code)
	realmID := firstNonEmpty(strings.TrimSpace(c.RealmID), strings.TrimSpace(g.CLI.CompanyID))

	if callbackURL != "" && code != "" {
		return errfmt.Usage("use either --callback-url or --code, not both")
	}

	if callbackURL == "" && code == "" && !g.CLI.NoInput {
		value, err := promptLine("Paste the full callback URL (press Enter to enter code manually): ")
		if err != nil {
			return err
		}
		callbackURL = value
	}

	if callbackURL != "" {
		if strings.TrimSpace(c.State) == "" {
			output.Warn("no OAuth state provided; the pasted callback URL will not be CSRF-verified")
		}
		parsedCode, parsedRealmID, err := auth.ParseCallbackURL(callbackURL, strings.TrimSpace(c.State))
		if err != nil {
			return err
		}
		code = parsedCode
		realmID = parsedRealmID
	} else {
		var err error
		code, err = requireSecretValue(code, "authorization code", g.CLI.NoInput)
		if err != nil {
			return err
		}
		realmID, err = requireValue(realmID, "realm ID", g.CLI.NoInput)
		if err != nil {
			return err
		}
		output.Warn("manual code entry skips OAuth state verification; only use codes you obtained directly for this app")
	}

	redirectURI, err := resolveExchangeRedirectURI(c.RedirectURI, g.Config, callbackURL)
	if err != nil {
		return err
	}

	if g.CLI.DryRun {
		output.Hint("[dry-run] would exchange code for company %s using redirect URI %s", realmID, redirectURI)
		return nil
	}

	token, err := auth.ExchangeCode(g.Ctx, clientID, clientSecret, redirectURI, code)
	if err != nil {
		return err
	}
	if err := saveAuthSession(g, realmID, "", token); err != nil {
		return err
	}

	output.Success("authenticated for company %s", realmID)
	return nil
}

type AuthImportCmd struct {
	RealmID      string `name:"realm-id" help:"Realm ID/company ID associated with the tokens."`
	TokenJSON    string `name:"token-json" help:"Raw JSON token response from Intuit or OAuth Playground. Use @path to read from a file or - to read from stdin."`
	AccessToken  string `name:"access-token" help:"Access token to store."`
	RefreshToken string `name:"refresh-token" help:"Refresh token to store."`
	ExpiresAt    string `name:"expires-at" help:"Access token expiry as RFC3339 or a duration like 55m. Defaults to 55m from now."`
	TokenType    string `name:"token-type" help:"OAuth token type. Defaults to Bearer."`
	CompanyName  string `name:"company-name" help:"Optional company name label to store locally."`
}

func (c *AuthImportCmd) Run(g *Globals) error {
	payload, err := parseImportedTokenPayload(strings.TrimSpace(c.TokenJSON))
	if err != nil {
		return err
	}

	realmID := firstNonEmpty(strings.TrimSpace(c.RealmID), payload.RealmID, strings.TrimSpace(g.CLI.CompanyID))
	accessToken := firstNonEmpty(strings.TrimSpace(c.AccessToken), payload.AccessToken)
	refreshToken := firstNonEmpty(strings.TrimSpace(c.RefreshToken), payload.RefreshToken)

	realmID, err = requireValue(realmID, "realm ID", g.CLI.NoInput)
	if err != nil {
		return err
	}
	accessToken, err = requireSecretValue(accessToken, "access token", g.CLI.NoInput)
	if err != nil {
		return err
	}

	if refreshToken == "" && !g.CLI.NoInput {
		refreshToken, err = promptSecret("Refresh token (optional but recommended): ")
		if err != nil {
			return err
		}
	}

	expiry, assumed, err := resolveImportedTokenExpiry(strings.TrimSpace(c.ExpiresAt), payload)
	if err != nil {
		return err
	}

	if g.CLI.DryRun {
		output.Hint("[dry-run] would import token for company %s", realmID)
		return nil
	}

	tokenType := firstNonEmpty(strings.TrimSpace(c.TokenType), payload.TokenType, "Bearer")

	token := &oauth2.Token{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    tokenType,
		Expiry:       expiry,
	}

	if err := saveAuthSession(g, realmID, strings.TrimSpace(c.CompanyName), token); err != nil {
		return err
	}

	if assumed {
		output.Hint("assuming imported access token expires at %s", expiry.Format(time.RFC3339))
	}
	if refreshToken == "" {
		output.Warn("no refresh token stored; the CLI will stop working when the access token expires")
	}

	output.Success("imported tokens for company %s", realmID)
	return nil
}

type importedTokenPayload struct {
	RealmID          string
	AccessToken      string
	RefreshToken     string
	TokenType        string
	ExpiresAt        string
	ExpiresInSeconds int64
}

type AuthLogoutCmd struct{}

func (c *AuthLogoutCmd) Run(g *Globals) error {
	realmID, err := g.ResolveCompanyID()
	if err != nil {
		return err
	}
	if err := auth.DeleteToken(realmID); err != nil {
		output.Warn("could not remove token: %v", err)
	}
	output.Success("logged out of company %s", realmID)
	return nil
}

type AuthStatusCmd struct{}

func (c *AuthStatusCmd) Run(g *Globals) error {
	realmID, err := g.ResolveCompanyID()
	if err != nil {
		return err
	}
	token, err := auth.LoadToken(realmID)
	if err != nil {
		return err
	}
	status := map[string]any{
		"company_id":            realmID,
		"authenticated":         true,
		"token_expiry":          token.Expiry.Format(time.RFC3339),
		"expired":               auth.IsTokenExpired(token),
		"refresh_token_present": token.RefreshToken != "",
	}
	co := g.Config.FindCompany(realmID)
	if co != nil {
		status["company_name"] = co.CompanyName
		status["environment"] = co.Environment
	}
	return WriteOutput(g.Ctx, status)
}

type AuthRefreshCmd struct{}

func (c *AuthRefreshCmd) Run(g *Globals) error {
	realmID, err := g.ResolveCompanyID()
	if err != nil {
		return err
	}
	token, err := auth.LoadToken(realmID)
	if err != nil {
		return err
	}
	clientID := g.Config.ResolveClientID()
	clientSecret := g.Config.ResolveClientSecret()
	if clientID == "" || clientSecret == "" {
		return errfmt.Config("QBO_CLIENT_ID and QBO_CLIENT_SECRET required")
	}
	newToken, err := auth.RefreshAccessToken(g.Ctx, clientID, clientSecret, token)
	if err != nil {
		return err
	}
	if err := auth.StoreToken(realmID, newToken); err != nil {
		return err
	}
	output.Success("token refreshed, expires %s", newToken.Expiry.Format(time.RFC3339))
	return nil
}

func resolveEnv(cli *CLI) string {
	if cli.Sandbox {
		return config.EnvSandbox
	}
	return config.EnvProduction
}

func saveAuthSession(g *Globals, realmID, companyName string, token *oauth2.Token) error {
	if err := auth.StoreToken(realmID, token); err != nil {
		return err
	}

	company := config.Company{
		RealmID:     realmID,
		CompanyName: companyName,
		Environment: resolveEnv(g.CLI),
	}
	if existing := g.Config.FindCompany(realmID); existing != nil && company.CompanyName == "" {
		company.CompanyName = existing.CompanyName
	}

	g.Config.AddOrUpdateCompany(company)
	if g.Config.DefaultCompany == "" {
		g.Config.DefaultCompany = realmID
	}
	if err := g.Config.Save(); err != nil {
		output.Warn("could not save config: %v", err)
	}
	return nil
}

func resolveExchangeRedirectURI(flagValue string, cfg *config.Config, callbackURL string) (string, error) {
	if value := strings.TrimSpace(flagValue); value != "" {
		return value, nil
	}
	if callbackURL != "" {
		u, err := url.Parse(callbackURL)
		if err != nil {
			return "", errfmt.Wrap(errfmt.ExitAuth, "invalid callback URL", err)
		}
		u.RawQuery = ""
		u.Fragment = ""
		return u.String(), nil
	}
	if value := cfg.ResolveRedirectURI(); value != "" {
		return value, nil
	}
	return auth.DefaultRedirectURI(), nil
}

func requireValue(value, label string, noInput bool) (string, error) {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value), nil
	}
	if noInput {
		return "", errfmt.Usage(fmt.Sprintf("%s required when --no-input is set", label))
	}
	return promptLine(fmt.Sprintf("Enter %s: ", label))
}

func requireSecretValue(value, label string, noInput bool) (string, error) {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value), nil
	}
	if noInput {
		return "", errfmt.Usage(fmt.Sprintf("%s required when --no-input is set", label))
	}
	return promptSecret(fmt.Sprintf("Enter %s: ", label))
}

func promptLine(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return "", errfmt.Wrap(errfmt.ExitError, "failed to read input", err)
		}
		return "", errfmt.New(errfmt.ExitAuth, "no input received")
	}
	return strings.TrimSpace(scanner.Text()), nil
}

func promptSecret(prompt string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return promptLine(prompt)
	}

	fmt.Fprint(os.Stderr, prompt)
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", errfmt.Wrap(errfmt.ExitError, "failed to read secret input", err)
	}
	return strings.TrimSpace(string(value)), nil
}

func parseImportedTokenExpiry(value string) (time.Time, bool, error) {
	if value == "" {
		return time.Now().Add(55 * time.Minute), true, nil
	}
	if d, err := time.ParseDuration(value); err == nil {
		return time.Now().Add(d), false, nil
	}
	expiry, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, false, errfmt.Wrap(errfmt.ExitUsage, "invalid --expires-at value (use RFC3339 or a duration like 55m)", err)
	}
	return expiry, false, nil
}

func resolveImportedTokenExpiry(value string, payload importedTokenPayload) (time.Time, bool, error) {
	if strings.TrimSpace(value) != "" {
		return parseImportedTokenExpiry(strings.TrimSpace(value))
	}
	if payload.ExpiresAt != "" {
		return parseImportedTokenExpiry(payload.ExpiresAt)
	}
	if payload.ExpiresInSeconds > 0 {
		return time.Now().Add(time.Duration(payload.ExpiresInSeconds) * time.Second), false, nil
	}
	return parseImportedTokenExpiry("")
}

func parseImportedTokenPayload(value string) (importedTokenPayload, error) {
	if value == "" {
		return importedTokenPayload{}, nil
	}

	rawValue, err := readRawValueInput(value)
	if err != nil {
		return importedTokenPayload{}, err
	}

	decoder := json.NewDecoder(strings.NewReader(rawValue))
	decoder.UseNumber()

	var raw any
	if err := decoder.Decode(&raw); err != nil {
		return importedTokenPayload{}, errfmt.Wrap(errfmt.ExitUsage, "invalid --token-json payload", err)
	}

	obj, ok := raw.(map[string]any)
	if !ok {
		return importedTokenPayload{}, errfmt.New(errfmt.ExitUsage, "--token-json must be a JSON object")
	}

	return importedTokenPayload{
		RealmID:          firstNonEmpty(stringValue(obj, "realmId", "realm_id", "companyId", "company_id"), stringValue(obj, "realm")),
		AccessToken:      stringValue(obj, "access_token", "accessToken"),
		RefreshToken:     stringValue(obj, "refresh_token", "refreshToken"),
		TokenType:        stringValue(obj, "token_type", "tokenType"),
		ExpiresAt:        stringValue(obj, "expires_at", "expiresAt", "expiry"),
		ExpiresInSeconds: int64Value(obj, "expires_in", "expiresIn"),
	}, nil
}

func readRawValueInput(value string) (string, error) {
	switch {
	case value == "-":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", errfmt.Wrap(errfmt.ExitError, "failed to read --token-json from stdin", err)
		}
		if strings.TrimSpace(string(data)) == "" {
			return "", errfmt.New(errfmt.ExitUsage, "--token-json stdin payload was empty")
		}
		return string(data), nil
	case strings.HasPrefix(value, "@"):
		path := strings.TrimSpace(strings.TrimPrefix(value, "@"))
		if path == "" {
			return "", errfmt.New(errfmt.ExitUsage, "--token-json file path cannot be empty")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", errfmt.Wrap(errfmt.ExitError, "failed to read --token-json file", err)
		}
		return string(data), nil
	default:
		return value, nil
	}
}

func stringValue(raw map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := raw[key]
		if !ok {
			continue
		}
		switch v := value.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		case json.Number:
			return v.String()
		case float64:
			return strconv.FormatInt(int64(v), 10)
		}
	}
	return ""
}

func int64Value(raw map[string]any, keys ...string) int64 {
	for _, key := range keys {
		value, ok := raw[key]
		if !ok {
			continue
		}
		switch v := value.(type) {
		case json.Number:
			if i, err := v.Int64(); err == nil {
				return i
			}
		case float64:
			return int64(v)
		case string:
			if i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return i
			}
		}
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
