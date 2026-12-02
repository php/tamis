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
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// renewBefore is how long before its expiry an installation token is replaced. GitHub makes them last one hour.
const renewBefore = 5 * time.Minute

// AppKey mints installation tokens of a GitHub App, so a run can outlast the hour one token lasts.
type AppKey struct {
	ClientID string
	Key      *rsa.PrivateKey
}

// NewAppKey reads the PEM private key GitHub generates for an App.
func NewAppKey(clientID, privateKey string) (*AppKey, error) {
	block, _ := pem.Decode([]byte(privateKey))
	if block == nil {
		return nil, errors.New("the App private key is not PEM encoded")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("the App private key is not the RSA key GitHub generates")
	}

	return &AppKey{ClientID: clientID, Key: key}, nil
}

// Client returns a client whose token reaches repositories only, and is replaced before it expires. Without
// permissions, the token holds every permission of the App. The repositories share one owner, whose installation
// of the App mints the tokens.
func (a *AppKey) Client(repositories []string, permissions map[string]string) (*Client, error) {
	owner, _, _ := strings.Cut(repositories[0], "/")
	names := make([]string, len(repositories))
	for i, r := range repositories {
		o, name, ok := strings.Cut(r, "/")
		if !ok || !strings.EqualFold(o, owner) || name == "" {
			return nil, fmt.Errorf("%s and %s must be repositories of the same owner", repositories[0], r)
		}
		names[i] = name
	}

	var installation int64
	c := New("")
	c.renew = func(ctx context.Context) (string, time.Time, error) {
		jwt, err := a.jwt()
		if err != nil {
			return "", time.Time{}, err
		}
		app := &Client{BaseURL: c.BaseURL, Token: jwt, HTTP: c.HTTP}
		if installation == 0 {
			var found struct {
				ID int64 `json:"id"`
			}
			if _, err := app.do(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/installation", c.BaseURL, repositories[0]), nil, &found); err != nil {
				return "", time.Time{}, err
			}
			installation = found.ID
		}
		var minted struct {
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		body := map[string]any{"repositories": names}
		if permissions != nil {
			body["permissions"] = permissions
		}
		_, err = app.do(ctx, http.MethodPost, fmt.Sprintf("%s/app/installations/%d/access_tokens", c.BaseURL, installation), body, &minted)

		return minted.Token, minted.ExpiresAt, err
	}

	return c, nil
}

// jwt authenticates as the App itself. GitHub refuses one that expires more than ten minutes ahead.
func (a *AppKey) jwt() (string, error) {
	now := time.Now()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	// iat is a minute in the past, so a clock slightly ahead of GitHub's does not void the token.
	claims, err := json.Marshal(map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": a.ClientID})
	if err != nil {
		return "", err
	}
	signed := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}

	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
