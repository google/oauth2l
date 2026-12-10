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
	"sync"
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
		// Stricter than RFC 6454 on purpose; see redirectGuard.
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
	// A same-origin hop followed by a hop to another origin is still
	// blocked.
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
	// net/http's default limit; written out so a change to maxRedirects
	// fails here.
	const limit = 10
	c := redirectGuard(&http.Client{})
	via := make([]*http.Request, limit)
	for i := range via {
		via[i] = redirectReq(t, "https://oauth2.example.com/token")
	}
	next := redirectReq(t, "https://oauth2.example.com/token")
	if err := c.CheckRedirect(next, via[:limit-1]); err != nil {
		t.Errorf("CheckRedirect() after %d redirects = %v, want nil", limit-1, err)
	}
	if err := c.CheckRedirect(next, via); err == nil {
		t.Errorf("CheckRedirect() after %d redirects = nil, want an error", limit)
	}
}

func TestRedirectGuardSameOriginUsesCallerPolicy(t *testing.T) {
	callerErr := errors.New("caller says no")
	var calls int
	c := redirectGuard(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		calls++
		return callerErr
	}})
	via := []*http.Request{redirectReq(t, "https://oauth2.example.com/token")}
	if got := c.CheckRedirect(redirectReq(t, "https://oauth2.example.com/v1/token"), via); got != callerErr {
		t.Errorf("same-origin CheckRedirect() = %v, want the caller's error %v", got, callerErr)
	}
	if calls != 1 {
		t.Errorf("caller CheckRedirect called %d times, want 1", calls)
	}
}

func TestRedirectGuardCrossOriginIgnoresCallerPolicy(t *testing.T) {
	// The caller allows every redirect, but a cross-origin one is blocked
	// before the caller's policy runs.
	var calls int
	c := redirectGuard(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		calls++
		return nil
	}})
	via := []*http.Request{redirectReq(t, "https://oauth2.example.com/token")}
	if got := c.CheckRedirect(redirectReq(t, "https://evil.example.net/token"), via); got != http.ErrUseLastResponse {
		t.Errorf("cross-origin CheckRedirect() = %v, want http.ErrUseLastResponse", got)
	}
	if calls != 0 {
		t.Errorf("caller CheckRedirect called %d times, want 0", calls)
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

// redirectTarget counts the requests it gets and records the Authorization
// header and body of the last one. It stands in for a host that a token
// request must never reach.
type redirectTarget struct {
	*httptest.Server
	hits atomic.Int32

	mu         sync.Mutex
	auth, body string
}

func (rt *redirectTarget) last() (auth, body string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.auth, rt.body
}

func newRedirectTarget(t *testing.T) *redirectTarget {
	t.Helper()
	rt := &redirectTarget{}
	rt.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rt.mu.Lock()
		rt.auth, rt.body = r.Header.Get("Authorization"), string(b)
		rt.mu.Unlock()
		rt.hits.Add(1)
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

// allRedirectCodes are the codes net/http follows. 307 and 308 replay a POST
// with its body; 301, 302 and 303 turn a POST into a GET without a body but
// still copy the Authorization header to the same hostname or a subdomain.
var allRedirectCodes = []int{
	http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
	http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
}

// The redirect target is another httptest server on 127.0.0.1, a different
// port but the same hostname, so an unguarded client would send it the
// impersonation Authorization header for every code, as
// TestPlainClientFollowsCrossOriginRedirect shows.
func TestTokenDoesNotFollowCrossOriginRedirect(t *testing.T) {
	for _, pr := range redirectProviders {
		for _, code := range allRedirectCodes {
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

// TestPlainClientFollowsCrossOriginRedirect documents why the guard exists:
// without it, net/http sends the request to the other host, with the
// Authorization header for every code and with the body for 307 and 308.
// The Authorization check skips rather than fails if a later Go release
// stops forwarding the header here, since that only makes the guard less
// needed and the guard tests don't depend on it.
func TestPlainClientFollowsCrossOriginRedirect(t *testing.T) {
	for _, code := range allRedirectCodes {
		t.Run(http.StatusText(code), func(t *testing.T) {
			target := newRedirectTarget(t)
			srv := newRedirectingServer(t, code, target.URL+"/token", oauthOK, nil)
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/token", strings.NewReader("refresh_token=secret"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer source-token")
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			switch n := target.hits.Load(); n {
			case 0:
				t.Skipf("net/http no longer follows a %d to the same hostname on another port; the baseline no longer applies", code)
			case 1:
			default:
				t.Fatalf("plain client: redirect target got %d requests, want 1", n)
			}
			auth, body := target.last()
			replays := code == http.StatusTemporaryRedirect || code == http.StatusPermanentRedirect
			switch {
			case replays && body == "":
				t.Skipf("net/http no longer resends the body on a %d; this part of the baseline no longer applies", code)
			case replays && body != "refresh_token=secret":
				t.Errorf("plain client: redirect target got body %q, want %q", body, "refresh_token=secret")
			case !replays && body != "":
				t.Errorf("plain client: redirect target got body %q on a %d, want none", body, code)
			}
			if auth != "Bearer source-token" {
				t.Skipf("net/http no longer forwards Authorization on a %d to the same hostname on another port (got %q); this part of the baseline no longer applies", code, auth)
			}
		})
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

// newRedirectChain serves routes: a request for a path in routes is
// redirected with that route's code and Location; any other path gets ok as
// a JSON 200. Every request's path is recorded in *paths.
func newRedirectChain(t *testing.T, routes map[string]redirectRoute, ok string, paths *[]string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		*paths = append(*paths, r.URL.Path)
		mu.Unlock()
		if rt, found := routes[r.URL.Path]; found {
			w.Header().Set("Location", rt.to)
			w.WriteHeader(rt.code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, ok)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type redirectRoute struct {
	code int
	to   string
}

// A client with no CheckRedirect still follows same-origin redirects.
func TestTokenFollowsSameOriginRedirectWithDefaultPolicy(t *testing.T) {
	for _, pr := range redirectProviders {
		t.Run(pr.name, func(t *testing.T) {
			var body string
			srv := newRedirectingServer(t, http.StatusTemporaryRedirect, "/moved", pr.ok, &body)
			p := pr.new(t, srv.URL, &http.Client{})

			tok, err := p.Token(t.Context())
			if err != nil {
				t.Fatalf("Token() error = %v", err)
			}
			if tok.Value != "good" {
				t.Errorf("Token().Value = %q, want %q", tok.Value, "good")
			}
			if !strings.Contains(body, pr.bodyHas) {
				t.Errorf("redirected request body = %q, want the original body (containing %q)", body, pr.bodyHas)
			}
		})
	}
}

// A client with no CheckRedirect stops a same-origin redirect loop after 10
// redirects, as net/http does by default.
func TestTokenStopsSameOriginRedirectLoop(t *testing.T) {
	for _, pr := range redirectProviders {
		t.Run(pr.name, func(t *testing.T) {
			var paths []string
			routes := map[string]redirectRoute{}
			for _, path := range []string{"/token", "/v1/projects/-/serviceAccounts/" + testTarget + ":generateAccessToken"} {
				routes[path] = redirectRoute{http.StatusTemporaryRedirect, path}
			}
			srv := newRedirectChain(t, routes, pr.ok, &paths)
			p := pr.new(t, srv.URL, &http.Client{})

			if tok, err := p.Token(t.Context()); err == nil {
				t.Fatalf("Token() = %v, want an error", tok)
			}
			// The original request plus 9 followed redirects.
			if got, want := len(paths), 10; got != want {
				t.Errorf("server got %d requests (%v), want %d", got, paths, want)
			}
		})
	}
}

// A same-origin hop followed by a cross-origin hop is blocked at the second
// hop, through Token.
func TestTokenDoesNotFollowCrossOriginRedirectAfterSameOriginHop(t *testing.T) {
	for _, pr := range redirectProviders {
		t.Run(pr.name, func(t *testing.T) {
			target := newRedirectTarget(t)
			var paths []string
			routes := map[string]redirectRoute{
				"/moved": {http.StatusTemporaryRedirect, target.URL + "/token"},
			}
			for _, path := range []string{"/token", "/v1/projects/-/serviceAccounts/" + testTarget + ":generateAccessToken"} {
				routes[path] = redirectRoute{http.StatusTemporaryRedirect, "/moved"}
			}
			srv := newRedirectChain(t, routes, pr.ok, &paths)
			p := pr.new(t, srv.URL, &http.Client{})

			tok, err := p.Token(t.Context())
			if err == nil {
				t.Fatalf("Token() = %v, want an error", tok)
			}
			checkBlockedRedirect(t, err, http.StatusTemporaryRedirect, target)
			if len(paths) != 2 || paths[1] != "/moved" {
				t.Errorf("server got requests for %v, want the token path then /moved", paths)
			}
		})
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
