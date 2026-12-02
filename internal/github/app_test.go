package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key, string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

// checkJWT fails the test unless auth carries a JWT of the App signed by key.
func checkJWT(t *testing.T, key *rsa.PrivateKey, auth string) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
	if !assert.Len(t, parts, 3, "not a JWT: %q", auth) {
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	assert.NoError(t, err)
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	assert.NoError(t, rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig), "the JWT is not signed by the App key")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	assert.NoError(t, err)
	var claims struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	assert.NoError(t, json.Unmarshal(raw, &claims))
	assert.Equal(t, "Iv1", claims.Iss)
	assert.LessOrEqual(t, claims.Exp-claims.Iat, int64(600), "GitHub refuses a JWT living more than ten minutes")
	assert.Greater(t, claims.Exp, time.Now().Unix())
}

// installation serves the installation of the App on o/r and mints tokens, the first one expiring after first.
func installation(t *testing.T, key *rsa.PrivateKey, first time.Duration, mints *atomic.Int32, minted func(body map[string]any)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/installation":
			checkJWT(t, key, r.Header.Get("Authorization"))
			fmt.Fprint(w, `{"id":42}`)
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/42/access_tokens":
			checkJWT(t, key, r.Header.Get("Authorization"))
			var body map[string]any
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			if minted != nil {
				minted(body)
			}
			n := mints.Add(1)
			expires := time.Now().Add(time.Hour)
			if n == 1 {
				expires = time.Now().Add(first)
			}
			fmt.Fprintf(w, `{"token":"tok%d","expires_at":%q}`, n, expires.UTC().Format(time.RFC3339))
		default:
			fmt.Fprintf(w, `{"login":%q}`, r.Header.Get("Authorization"))
		}
	}))
	t.Cleanup(srv.Close)

	return srv
}

func testClient(t *testing.T, srv *httptest.Server, pemKey string, repositories []string, permissions map[string]string) *Client {
	t.Helper()
	app, err := NewAppKey("Iv1", pemKey)
	require.NoError(t, err)
	c, err := app.Client(repositories, permissions)
	require.NoError(t, err)
	c.BaseURL, c.HTTP = srv.URL, srv.Client()

	return c
}

func TestAppClientMintsAScopedToken(t *testing.T) {
	key, pemKey := newTestKey(t)
	var mints atomic.Int32
	var body map[string]any
	srv := installation(t, key, time.Hour, &mints, func(b map[string]any) { body = b })
	c := testClient(t, srv, pemKey, []string{"o/r", "O/r-security"}, map[string]string{"issues": "read"})

	login, err := c.Login(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "Bearer tok1", login, "the request does not carry the minted token")
	assert.Equal(t, map[string]any{"repositories": []any{"r", "r-security"}, "permissions": map[string]any{"issues": "read"}}, body)

	_, err = c.Login(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, 1, mints.Load(), "a token far from its expiry was minted again")
}

func TestAppClientWithoutPermissionsAsksForNone(t *testing.T) {
	key, pemKey := newTestKey(t)
	var mints atomic.Int32
	var body map[string]any
	srv := installation(t, key, time.Hour, &mints, func(b map[string]any) { body = b })
	c := testClient(t, srv, pemKey, []string{"o/r"}, nil)

	_, err := c.Login(context.Background())
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"repositories": []any{"r"}}, body, "GitHub gives the token every permission of the App only without a permissions field")
}

func TestAppClientRenewsATokenCloseToItsExpiry(t *testing.T) {
	key, pemKey := newTestKey(t)
	var mints atomic.Int32
	srv := installation(t, key, time.Minute, &mints, nil)
	c := testClient(t, srv, pemKey, []string{"o/r"}, nil)

	first, err := c.Login(context.Background())
	require.NoError(t, err)
	second, err := c.Login(context.Background())
	require.NoError(t, err)
	third, err := c.Login(context.Background())
	require.NoError(t, err)

	assert.Equal(t, []string{"Bearer tok1", "Bearer tok2", "Bearer tok2"}, []string{first, second, third})
}

func TestAppClientKeepsTheTokenWhileARenewalFails(t *testing.T) {
	_, pemKey := newTestKey(t)
	var mints atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/installation":
			fmt.Fprint(w, `{"id":42}`)
		case "/app/installations/42/access_tokens":
			if mints.Add(1) > 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			fmt.Fprintf(w, `{"token":"tok1","expires_at":%q}`, time.Now().Add(time.Minute).UTC().Format(time.RFC3339))
		default:
			fmt.Fprintf(w, `{"login":%q}`, r.Header.Get("Authorization"))
		}
	}))
	t.Cleanup(srv.Close)
	c := testClient(t, srv, pemKey, []string{"o/r"}, nil)

	for range 3 {
		login, err := c.Login(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "Bearer tok1", login)
	}
	assert.EqualValues(t, 3, mints.Load(), "each request close to the expiry tries a renewal")
}

func TestAppClientFailsWithoutAToken(t *testing.T) {
	key, pemKey := newTestKey(t)
	for name, status := range map[string]int{"no installation": http.StatusNotFound, "refused permissions": http.StatusUnprocessableEntity, "unavailable": http.StatusBadGateway} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				checkJWT(t, key, r.Header.Get("Authorization"))
				if r.URL.Path == "/repos/o/r/installation" && status != http.StatusNotFound {
					fmt.Fprint(w, `{"id":42}`)
					return
				}
				if r.URL.Path != "/repos/o/r/installation" && r.URL.Path != "/app/installations/42/access_tokens" {
					calls.Add(1)
				}
				w.WriteHeader(status)
			}))
			t.Cleanup(srv.Close)
			c := testClient(t, srv, pemKey, []string{"o/r"}, map[string]string{"issues": "write"})

			_, err := c.Login(context.Background())
			require.EqualError(t, err, fmt.Sprintf("renewing the installation token: github: HTTP %d", status))
			assert.NotErrorIs(t, err, ErrNotFound, "a missing installation reads as a missing resource")
			assert.Zero(t, calls.Load(), "the request went out without a token")
		})
	}
}

func TestAppClientRefusesRepositoriesOfTwoOwners(t *testing.T) {
	_, pemKey := newTestKey(t)
	app, err := NewAppKey("Iv1", pemKey)
	require.NoError(t, err)

	_, err = app.Client([]string{"o/r", "other/r-security"}, nil)
	require.EqualError(t, err, "o/r and other/r-security must be repositories of the same owner")
	_, err = app.Client([]string{"o/r", "r-security"}, nil)
	require.Error(t, err, "a repository without its owner")
}

func TestNewAppKeyRefusesAnotherKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	_, err = NewAppKey("Iv1", "not a key")
	require.EqualError(t, err, "the App private key is not PEM encoded")
	_, err = NewAppKey("Iv1", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})))
	require.EqualError(t, err, "the App private key is not the RSA key GitHub generates")
}
