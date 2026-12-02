package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/php/tamis/internal/github"
	"github.com/php/tamis/internal/triage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestParseSince(t *testing.T) {
	for in, want := range map[string]time.Time{
		"":                     {},
		"2026-10-22":           time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC),
		"2026-10-22T14:00:00Z": time.Date(2026, 10, 22, 14, 0, 0, 0, time.UTC),
	} {
		got, err := parseSince(in)
		assert.NoError(t, err, "%q", in)
		assert.WithinDuration(t, want, got, 0, "%q", in)
	}

	_, err := parseSince("yesterday")
	assert.Error(t, err, "an invalid date should fail")
}

func TestSelectAgent(t *testing.T) {
	for name, want := range map[string][2]string{"": {"claude", defaultClaudeModel}, "claude": {"claude", defaultClaudeModel}, "openai": {"codex", defaultOpenAIModel}} {
		agent, model, err := selectAgent(name, "", "key")
		assert.NoError(t, err, "%q", name)
		assert.Equal(t, want[0], agent, "%q", name)
		assert.Equal(t, want[1], model, "%q", name)
	}

	agent, model, err := selectAgent("openai", "", "at-token")
	assert.NoError(t, err, "a Codex access token")
	assert.Equal(t, "codex-token", agent, "a Codex access token")
	assert.Equal(t, defaultCodexTokenModel, model, "a Codex access token")

	agent, _, _ = selectAgent("claude", "", "at-key")
	assert.Equal(t, "claude", agent, "only the openai engine reads a Codex access token")

	_, model, _ = selectAgent("claude", "claude-sonnet-5-5", "key")
	assert.Equal(t, "claude-sonnet-5-5", model, "an explicit model should be kept")

	_, _, err = selectAgent("gemini", "", "key")
	assert.Error(t, err, "an unknown engine should fail")
	_, _, err = selectAgent("claude", "", "")
	assert.Error(t, err, "a missing API key should fail")
}

func TestRunValidatesConfiguration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"since required":        {map[string]string{"REPOSITORY": "o/r", "GH_TOKEN": "t", "LLM_API_KEY": "k", "COMMENT": "true"}, "SINCE is required with COMMENT"},
		"since optional":        {map[string]string{"REPOSITORY": "o/r", "GH_TOKEN": "t", "LLM_API_KEY": "k"}, "OUTPUT_DIR is required"},
		"token required":        {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "LLM_API_KEY": "k"}, "GH_TOKEN, or APP_CLIENT_ID and APP_PRIVATE_KEY, are required"},
		"app key alone":         {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_PRIVATE_KEY": key}, "APP_CLIENT_ID and APP_PRIVATE_KEY go together"},
		"app client id alone":   {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1"}, "APP_CLIENT_ID and APP_PRIVATE_KEY go together"},
		"app and token":         {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": key, "GH_TOKEN": "t"}, "GH_TOKEN and ISSUES_TOKEN must stay unset with APP_CLIENT_ID"},
		"app and issues token":  {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": key, "ISSUES_REPOSITORY": "o/r-security", "ISSUES_TOKEN": "t"}, "GH_TOKEN and ISSUES_TOKEN must stay unset with APP_CLIENT_ID"},
		"invalid app key":       {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": "key"}, "the App private key is not PEM encoded"},
		"app on two owners":     {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": key, "ISSUES_REPOSITORY": "other/r-security"}, "o/r and other/r-security must be repositories of the same owner"},
		"app accepted":          {map[string]string{"REPOSITORY": "o/r", "LLM_API_KEY": "k", "APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": key, "ISSUES_REPOSITORY": "o/r-security"}, "OUTPUT_DIR is required"},
		"api key required":      {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t"}, "LLM_API_KEY is required"},
		"invalid daybreak":      {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "DAYBREAK": "maybe"}, "DAYBREAK"},
		"daybreak needs openai": {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "DAYBREAK": "true"}, "DAYBREAK requires ENGINE=openai"},
		"output required":       {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k"}, "OUTPUT_DIR is required"},
		"issues token required": {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "ISSUES_REPOSITORY": "o/r-security"}, "ISSUES_REPOSITORY needs an ISSUES_TOKEN of its own"},
		"issues token reused":   {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "ISSUES_REPOSITORY": "o/r-security", "ISSUES_TOKEN": "t"}, "ISSUES_REPOSITORY needs an ISSUES_TOKEN of its own"},
		"invalid force":         {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "FORCE": "maybe"}, "FORCE"},
		"invalid close":         {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "CLOSE_DUPLICATES": "maybe"}, "CLOSE_DUPLICATES"},
		"close without issues":  {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "CLOSE_DUPLICATES": "true"}, "CLOSE_DUPLICATES needs ISSUES_REPOSITORY"},
		"invalid comment":       {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "COMMENT": "maybe"}, "COMMENT"},
		"references required":   {map[string]string{"REPOSITORY": "o/r", "SINCE": "2026-10-22", "GH_TOKEN": "t", "LLM_API_KEY": "k", "OUTPUT_DIR": t.TempDir()}, "REFERENCES must list"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"REPOSITORY", "GITHUB_REPOSITORY", "ADVISORY", "REPO_PATH", "BOT_LOGIN", "DAYBREAK", "SINCE", "GH_TOKEN", "ENGINE", "MODEL", "LLM_API_KEY", "OUTPUT_DIR", "REFERENCES", "PROJECT", "ISSUES_REPOSITORY", "ISSUES_TOKEN", "CLOSE_DUPLICATES", "COMMENT", "PACKS", "FORCE", "APP_CLIENT_ID", "APP_PRIVATE_KEY"} {
				t.Setenv(k, tc.env[k])
			}

			require.ErrorContains(t, run(context.Background(), log), tc.want)
			assert.Empty(t, os.Getenv("APP_PRIVATE_KEY"), "the App private key stays in the environment docker and git inherit")
		})
	}
}

func TestGitHubClientsScopeTheAppTokens(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	for name, tc := range map[string]struct {
		issues string
		want   map[string]any
	}{
		"with issues": {"o/r-security", map[string]any{
			"o/r":          map[string]any{"repositories": []any{"r", "r-security"}, "permissions": map[string]any{"repository_advisories": "write", "organization_projects": "write", "issues": "read"}},
			"o/r-security": map[string]any{"repositories": []any{"r-security"}, "permissions": map[string]any{"issues": "write", "organization_projects": "write"}},
		}},
		"without issues": {"", map[string]any{"o/r": map[string]any{"repositories": []any{"r"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			// Each repository gets an installation of its own, so a minted token names the client it went to.
			installations := map[string]string{"/repos/o/r/installation": "1", "/repos/o/r-security/installation": "2"}
			owners := map[string]string{"/app/installations/1/access_tokens": "o/r", "/app/installations/2/access_tokens": "o/r-security"}
			minted := map[string]any{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if id, ok := installations[r.URL.Path]; ok {
					fmt.Fprintf(w, `{"id":%s}`, id)
					return
				}
				if repo, ok := owners[r.URL.Path]; ok {
					var body map[string]any
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					minted[repo] = body
					fmt.Fprintf(w, `{"token":"t","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
					return
				}
				fmt.Fprint(w, `{"login":"acme-tamis[bot]"}`)
			}))
			t.Cleanup(srv.Close)
			for k, v := range map[string]string{"APP_CLIENT_ID": "Iv1", "APP_PRIVATE_KEY": key, "GH_TOKEN": "", "ISSUES_TOKEN": ""} {
				t.Setenv(k, v)
			}
			cfg := triage.Config{Repo: "o/r", IssuesRepository: tc.issues}

			gh, err := githubClients(&cfg)
			require.NoError(t, err)
			clients := []*github.Client{gh}
			if tc.issues != "" {
				clients = append(clients, cfg.Issues.(*github.Client))
			} else {
				assert.Nil(t, cfg.Issues, "an issues client without an issues repository")
			}
			for _, c := range clients {
				c.BaseURL, c.HTTP = srv.URL, srv.Client()
				_, err := c.Login(t.Context())
				require.NoError(t, err)
			}

			assert.Equal(t, tc.want, minted)
		})
	}
}

func TestCreateBoardValidatesArguments(t *testing.T) {
	for name, tc := range map[string]struct {
		args  []string
		token string
		want  string
	}{
		"no organisation": {nil, "t", "usage: tamis create-board ORG"},
		"two arguments":   {[]string{"acme", "extra"}, "t", "usage: tamis create-board ORG"},
		"token required":  {[]string{"acme"}, "", "GH_TOKEN is required"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("GH_TOKEN", tc.token)

			require.EqualError(t, createBoard(context.Background(), tc.args), tc.want)
		})
	}
}

func TestInitValidatesArguments(t *testing.T) {
	for name, tc := range map[string]struct {
		args       []string
		token, key string
		want       string
	}{
		"no repository":  {[]string{"-references", "main"}, "t", "k", "usage: tamis init"},
		"no org":         {[]string{"-repository", "/project", "-references", "main"}, "t", "k", "usage: tamis init"},
		"no references":  {[]string{"-repository", "acme/project"}, "t", "k", "usage: tamis init"},
		"11 references":  {[]string{"-repository", "acme/project", "-references", "a b c d e f g h i j k"}, "t", "k", "-references must list at most ten references"},
		"unknown engine": {[]string{"-repository", "acme/project", "-references", "main", "-engine", "gemini"}, "t", "k", `unknown engine "gemini"`},
		"no token":       {[]string{"-repository", "acme/project", "-references", "main"}, "", "k", "GH_TOKEN and LLM_API_KEY are required"},
		"no key":         {[]string{"-repository", "acme/project", "-references", "main"}, "t", "", "GH_TOKEN and LLM_API_KEY are required"},
		"unknown pack":   {[]string{"-repository", "acme/project", "-references", "main", "-packs", "php-src nope"}, "t", "k", `unknown pack "nope"`},
		"unknown flag":   {[]string{"-repo", "acme/project"}, "t", "k", "flag provided but not defined: -repo"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("GH_TOKEN", tc.token)
			t.Setenv("LLM_API_KEY", tc.key)

			require.ErrorContains(t, initProject(context.Background(), tc.args, io.Discard), tc.want)
		})
	}
}

func TestInitHelpIsNotAnError(t *testing.T) {
	require.NoError(t, initProject(context.Background(), []string{"-h"}, io.Discard))
}

// GitHub refuses to run an action whose manifest does not parse, with no test of its own to tell.
func TestActionManifestParses(t *testing.T) {
	data, err := os.ReadFile("../../action.yml")
	require.NoError(t, err)
	var manifest struct {
		Inputs map[string]struct {
			Description string `yaml:"description"`
		} `yaml:"inputs"`
	}

	require.NoError(t, yaml.Unmarshal(data, &manifest))

	require.NotEmpty(t, manifest.Inputs)
	for name, input := range manifest.Inputs {
		require.NotEmpty(t, input.Description, "the %s input lost its description", name)
	}
	require.Error(t, yaml.Unmarshal([]byte("inputs:\n  since:\n    description: Required with `comment: true` unless set.\n"), &manifest), "the test would not catch the colon that broke the manifest")
}
