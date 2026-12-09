//
// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oauth2lib

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func redirectReq(t *testing.T, s string) *http.Request {
	t.Helper()
	return &http.Request{URL: mustURL(t, s)}
}

func TestRedirectGuardPolicy(t *testing.T) {
	tests := []struct {
		name     string
		from, to string
		want     error
	}{
		{"same origin", "https://oauth2.example.com/token", "https://oauth2.example.com/v1/token", nil},
		{"host differs only in ASCII case", "https://oauth2.example.com/token", "https://OAuth2.Example.COM/v1/token", nil},
		{"other host", "https://oauth2.example.com/token", "https://evil.example.net/token", http.ErrUseLastResponse},
		{"subdomain", "https://example.com/token", "https://sub.example.com/token", http.ErrUseLastResponse},
		{"https to http, same host", "https://oauth2.example.com/token", "http://oauth2.example.com/token", http.ErrUseLastResponse},
		{"http to https, same host", "http://127.0.0.1:8080/token", "https://127.0.0.1:8080/token", http.ErrUseLastResponse},
		{"other port", "https://oauth2.example.com/token", "https://oauth2.example.com:8443/token", http.ErrUseLastResponse},
		{"explicit default port", "https://oauth2.example.com/token", "https://oauth2.example.com:443/token", http.ErrUseLastResponse},
		// strings.EqualFold would treat the Kelvin sign (U+212A) as "k".
		{"Unicode case folding", "https://k.example.com/token", "https://\u212a.example.com/token", http.ErrUseLastResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := redirectGuard(&http.Client{})
			via := []*http.Request{redirectReq(t, tt.from)}
			if got := c.CheckRedirect(redirectReq(t, tt.to), via); got != tt.want {
				t.Errorf("CheckRedirect(%s -> %s) = %v, want %v", tt.from, tt.to, got, tt.want)
			}
		})
	}
}

func TestRedirectGuardComparesWithFirstRequest(t *testing.T) {
	// Each hop is compared with the original request (via[0]), so a
	// same-origin hop followed by a hop to another origin is still blocked.
	c := redirectGuard(&http.Client{})
	via := []*http.Request{
		redirectReq(t, "https://oauth2.example.com/token"),
		redirectReq(t, "https://oauth2.example.com/v1/token"),
	}
	if got := c.CheckRedirect(redirectReq(t, "https://evil.example.net/token"), via); got != http.ErrUseLastResponse {
		t.Errorf("CheckRedirect() = %v, want http.ErrUseLastResponse", got)
	}
}

func TestRedirectGuardDefaultLimit(t *testing.T) {
	c := redirectGuard(&http.Client{})
	via := make([]*http.Request, maxRedirects)
	for i := range via {
		via[i] = redirectReq(t, "https://oauth2.example.com/token")
	}
	next := redirectReq(t, "https://oauth2.example.com/token")
	if err := c.CheckRedirect(next, via[:maxRedirects-1]); err != nil {
		t.Errorf("CheckRedirect() after %d redirects = %v, want nil", maxRedirects-1, err)
	}
	if err := c.CheckRedirect(next, via); err == nil {
		t.Errorf("CheckRedirect() after %d redirects = nil, want an error", maxRedirects)
	}
}

func TestRedirectGuardChainsCallerPolicy(t *testing.T) {
	callerErr := errors.New("caller says no")
	var calls int
	caller := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		calls++
		return callerErr
	}}
	c := redirectGuard(caller)
	via := []*http.Request{redirectReq(t, "https://oauth2.example.com/token")}

	// Same origin: the caller's policy decides.
	if got := c.CheckRedirect(redirectReq(t, "https://oauth2.example.com/v1/token"), via); got != callerErr {
		t.Errorf("same-origin CheckRedirect() = %v, want the caller's error", got)
	}
	// Other origin: blocked before the caller's policy runs, so a caller
	// that allows every redirect can't re-enable it.
	if got := c.CheckRedirect(redirectReq(t, "https://evil.example.net/token"), via); got != http.ErrUseLastResponse {
		t.Errorf("cross-origin CheckRedirect() = %v, want http.ErrUseLastResponse", got)
	}
	if calls != 1 {
		t.Errorf("caller CheckRedirect called %d times, want 1", calls)
	}
}

func TestRedirectGuardDoesNotModifyClient(t *testing.T) {
	tr := &http.Transport{}
	caller := &http.Client{Transport: tr, Timeout: time.Minute}
	c := redirectGuard(caller)
	if c == caller {
		t.Fatal("redirectGuard returned the caller's client")
	}
	if caller.CheckRedirect != nil {
		t.Error("caller's CheckRedirect was set")
	}
	if c.Transport != tr || c.Timeout != time.Minute {
		t.Error("the copy lost the caller's Transport or Timeout")
	}
}

// redirectTarget counts the requests it gets. It stands in for a host that a
// token request must never reach.
type redirectTarget struct {
	*httptest.Server
	hits atomic.Int32
}

func newRedirectTarget(t *testing.T) *redirectTarget {
	t.Helper()
	rt := &redirectTarget{}
	rt.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.hits.Add(1)
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"stolen","expires_in":3600,"accessToken":"stolen","expireTime":"2099-01-01T00:00:00Z"}`)
	}))
	t.Cleanup(rt.Close)
	return rt
}

// newRedirectingServer answers the first path with code and a Location of
// to (absolute, or a path on the same server). A request for any other path
// gets ok as a JSON 200 and its body is recorded in *gotBody.
func newRedirectingServer(t *testing.T, code int, to, ok string, gotBody *string) *httptest.Server {
	t.Helper()
	var first atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if first.CompareAndSwap(false, true) {
			w.Header().Set("Location", to)
			w.WriteHeader(code)
			return
		}
		if gotBody != nil {
			*gotBody = string(b)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, ok)
	}))
	t.Cleanup(srv.Close)
	return srv
}

const (
	oauthOK = `{"access_token":"good","token_type":"Bearer","expires_in":3600}`
	iamOK   = `{"accessToken":"good","expireTime":"2099-01-01T00:00:00Z"}`
)

// redirectProviders builds each kind of token provider against tokenURL (for
// user and service account) or endpoint (for impersonation), all with
// client.
var redirectProviders = []struct {
	name    string
	ok      string
	bodyHas string // a part of the original request body
	new     func(t *testing.T, base string, client *http.Client) auth.TokenProvider
}{
	{"authorized_user", oauthOK, "refresh_token=refresh-1", func(t *testing.T, base string, client *http.Client) auth.TokenProvider {
		p, err := newUserTokenProvider(&Config{JSON: userJSON(t, map[string]any{"token_uri": base + "/token"}), Client: client})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}},
	{"service_account 2LO", oauthOK, "assertion=", func(t *testing.T, base string, client *http.Client) auth.TokenProvider {
		p, err := newServiceAccountTokenProvider(&Config{JSON: saJSON(t, map[string]any{"token_uri": base + "/token"}), Client: client})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}},
	{"impersonation", iamOK, `"lifetime":"3600s"`, func(t *testing.T, base string, client *http.Client) auth.TokenProvider {
		source, _ := newSource("")
		p, err := newImpersonatedTokenProvider(context.Background(), &ImpersonationConfig{
			Source:   source,
			Target:   testTarget,
			Scopes:   []string{"s1"},
			Endpoint: base + "/",
			Client:   client,
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}},
}

func TestTokenDoesNotFollowCrossOriginRedirect(t *testing.T) {
	for _, pr := range redirectProviders {
		for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(pr.name+"/"+http.StatusText(code), func(t *testing.T) {
				target := newRedirectTarget(t)
				srv := newRedirectingServer(t, code, target.URL+"/token", pr.ok, nil)
				client := &http.Client{}
				p := pr.new(t, srv.URL, client)

				tok, err := p.Token(context.Background())
				if err == nil {
					t.Fatalf("Token() = %v, want an error", tok)
				}
				checkBlockedRedirect(t, err, code, target)
				if client.CheckRedirect != nil {
					t.Error("Config.Client.CheckRedirect was modified")
				}
			})
		}
	}
}

func TestTokenUnguardedClientWouldLeak(t *testing.T) {
	// Documents why the guard exists: net/http on its own replays the POST
	// body to the other host.
	target := newRedirectTarget(t)
	srv := newRedirectingServer(t, http.StatusTemporaryRedirect, target.URL+"/token", oauthOK, nil)
	resp, err := (&http.Client{}).Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("refresh_token=secret"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if n := target.hits.Load(); n != 1 {
		t.Fatalf("unguarded client: redirect target got %d requests, want 1", n)
	}
}

func TestTokenFollowsSameOriginRedirect(t *testing.T) {
	for _, pr := range redirectProviders {
		for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			t.Run(pr.name+"/"+http.StatusText(code), func(t *testing.T) {
				var body string
				srv := newRedirectingServer(t, code, "/moved", pr.ok, &body)
				var calls int
				client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
					calls++
					return nil
				}}
				p := pr.new(t, srv.URL, client)

				tok, err := p.Token(context.Background())
				if err != nil {
					t.Fatalf("Token() error = %v", err)
				}
				if tok.Value != "good" {
					t.Errorf("Token().Value = %q, want %q", tok.Value, "good")
				}
				if !strings.Contains(body, pr.bodyHas) {
					t.Errorf("redirected request body = %q, want the original body (containing %q)", body, pr.bodyHas)
				}
				if calls != 1 {
					t.Errorf("caller CheckRedirect called %d times, want 1", calls)
				}
			})
		}
	}
}

// checkBlockedRedirect checks that err reports a redirect with status code
// that was not followed: target got no request, and err is a non-transient
// *RefreshError (so callers don't retry it) with that status.
func checkBlockedRedirect(t *testing.T, err error, code int, target *redirectTarget) {
	t.Helper()
	var re *RefreshError
	if !errors.As(err, &re) || re.StatusCode != code {
		t.Errorf("Token() error = %#v, want a *RefreshError with StatusCode %d", err, code)
	} else if re.Kind != KindUnknown {
		t.Errorf("RefreshError.Kind = %v, want KindUnknown", re.Kind)
	}
	if errors.Is(err, ErrTransient) {
		t.Errorf("Token() error = %v, should not match ErrTransient", err)
	}
	if n := target.hits.Load(); n != 0 {
		t.Errorf("redirect target got %d requests, want 0", n)
	}
}

// TestPublicAPIDoesNotFollowCrossOriginRedirect covers the exported entry
// points, including an impersonated_service_account whose source refresh is
// redirected (its client reaches the source through SourceConfig).
func TestPublicAPIDoesNotFollowCrossOriginRedirect(t *testing.T) {
	tests := []struct {
		name  string
		ok    string
		creds func(t *testing.T, base string, client *http.Client) (*auth.Credentials, error)
	}{
		{"BuildCredentials authorized_user", oauthOK, func(t *testing.T, base string, client *http.Client) (*auth.Credentials, error) {
			return BuildCredentials(t.Context(), &Config{JSON: userJSON(t, map[string]any{"token_uri": base + "/token"}), Client: client})
		}},
		{"BuildCredentials service_account", oauthOK, func(t *testing.T, base string, client *http.Client) (*auth.Credentials, error) {
			return BuildCredentials(t.Context(), &Config{JSON: saJSON(t, map[string]any{"token_uri": base + "/token"}), Client: client})
		}},
		{"BuildCredentials impersonated_service_account source", oauthOK, func(t *testing.T, base string, client *http.Client) (*auth.Credentials, error) {
			src := userJSON(t, map[string]any{"token_uri": base + "/token"})
			return BuildCredentials(t.Context(), &Config{JSON: impersonatedJSON(t, src, nil), Scopes: []string{"s1"}, Client: client})
		}},
		{"Impersonate", iamOK, func(t *testing.T, base string, client *http.Client) (*auth.Credentials, error) {
			source, _ := newSource("")
			return Impersonate(t.Context(), &ImpersonationConfig{
				Source: source, Target: testTarget, Scopes: []string{"s1"}, Endpoint: base + "/", Client: client,
			})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := newRedirectTarget(t)
			srv := newRedirectingServer(t, http.StatusTemporaryRedirect, target.URL+"/token", tt.ok, nil)
			client := &http.Client{}
			creds, err := tt.creds(t, srv.URL, client)
			if err != nil {
				t.Fatalf("building credentials: %v", err)
			}
			tok, err := creds.Token(t.Context())
			if err == nil {
				t.Fatalf("Token() = %v, want an error", tok)
			}
			checkBlockedRedirect(t, err, http.StatusTemporaryRedirect, target)
			if client.CheckRedirect != nil {
				t.Error("Config.Client.CheckRedirect was modified")
			}
		})
	}
}
