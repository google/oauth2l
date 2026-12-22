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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// fakeResponse is a canned answer from fakeServer.
type fakeResponse struct {
	status      int    // 0 means 200
	body        string // sent as JSON unless contentType is set
	contentType string
	closeConn   bool          // close the connection without answering
	delay       time.Duration // wait first; stops early if the client cancels
	// arrived, if set, is closed when the request arrives, so a test can
	// act while the request is in flight. Use each response once.
	arrived chan struct{}
}

// fakeServer is a minimal fake token endpoint: it answers requests with the
// queued responses in order and records the form of each request.
type fakeServer struct {
	*httptest.Server
	t testing.TB

	mu        sync.Mutex
	responses []fakeResponse
	forms     []url.Values
}

func newFakeServer(t testing.TB, responses ...fakeResponse) *fakeServer {
	t.Helper()
	f := &fakeServer{t: t, responses: responses}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	f.mu.Lock()
	f.forms = append(f.forms, r.PostForm)
	if len(f.responses) == 0 {
		f.mu.Unlock()
		f.t.Errorf("fakeServer: unexpected request %s %s", r.Method, r.URL.Path)
		http.Error(w, "no response queued", http.StatusInternalServerError)
		return
	}
	resp := f.responses[0]
	f.responses = f.responses[1:]
	f.mu.Unlock()
	writeFake(f.t, w, r, resp)
}

func writeFake(t testing.TB, w http.ResponseWriter, r *http.Request, resp fakeResponse) {
	if resp.arrived != nil {
		close(resp.arrived)
	}
	if resp.delay > 0 {
		select {
		case <-time.After(resp.delay):
		case <-r.Context().Done():
			return
		}
	}
	if resp.closeConn {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("fakeServer: hijack: %v", err)
			return
		}
		conn.Close()
		return
	}
	ct := resp.contentType
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	if resp.status != 0 {
		w.WriteHeader(resp.status)
	}
	io.WriteString(w, resp.body)
}

func newPost(t *testing.T, u string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader("grant_type=refresh_token"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// fakeAccessToken and friends are built at run time so they don't look like
// real credentials to secret scanners.
var (
	fakeAccessToken  = "ya" + "29.a0AfH6SMfakeAccessToken"
	fakeRefreshToken = "1" + "//0gfakeRefreshToken"
	fakeJWT          = "ey" + "JhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl"
	fakeClientSecret = "GOC" + "SPX-fakeClientSecret"
	fakeEncodedRT    = "1" + "%2F%2F0gfakeRefreshToken"
)

func TestClassifyResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		wantKind ErrorKind
		wantCode string
		wantSub  string
		wantDesc string
	}{
		{"rapt_required", 400, `{"error":"invalid_grant","error_subtype":"rapt_required","error_description":"reauth related error"}`,
			KindReauthRequired, "invalid_grant", "rapt_required", "reauth related error"},
		{"invalid_rapt", 400, `{"error":"invalid_grant","error_subtype":"invalid_rapt"}`,
			KindReauthRequired, "invalid_grant", "invalid_rapt", ""},
		{"invalid_grant", 400, `{"error":"invalid_grant","error_description":"Token has been expired or revoked."}`,
			KindInvalidGrant, "invalid_grant", "", "Token has been expired or revoked."},
		{"invalid_grant other subtype", 400, `{"error":"invalid_grant","error_subtype":"something_else"}`,
			KindInvalidGrant, "invalid_grant", "something_else", ""},
		{"CAA access_denied 400", 400, `{"error":"access_denied","error_description":"Account restricted"}`,
			KindAccessDenied, "access_denied", "", "Account restricted"},
		{"access_denied 403", 403, `{"error":"access_denied"}`, KindAccessDenied, "access_denied", "", ""},
		{"invalid_client", 401, `{"error":"invalid_client"}`, KindInvalidGrant, "invalid_client", "", ""},
		{"invalid_scope", 400, `{"error":"invalid_scope"}`, KindInvalidGrant, "invalid_scope", "", ""},
		{"invalid_request", 400, `{"error":"invalid_request"}`, KindInvalidGrant, "invalid_request", "", ""},
		{"unauthorized_client", 400, `{"error":"unauthorized_client"}`, KindInvalidGrant, "unauthorized_client", "", ""},
		{"unsupported_grant_type", 400, `{"error":"unsupported_grant_type"}`, KindInvalidGrant, "unsupported_grant_type", "", ""},
		{"500 beats body", 500, `{"error":"invalid_grant"}`, KindTransient, "invalid_grant", "", ""},
		{"503", 503, `{"error":"server_error"}`, KindTransient, "server_error", "", ""},
		{"408", 408, ``, KindTransient, "", "", ""},
		{"429", 429, `{"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED"}}`,
			KindTransient, "RESOURCE_EXHAUSTED", "", "Quota exceeded"},
		{"proxy HTML 502", 502, `<html>Bad Gateway</html>`, KindTransient, "", "", ""},
		{"IAM permission denied", 403, `{"error":{"code":403,"message":"Permission 'iam.serviceAccounts.getAccessToken' denied","status":"PERMISSION_DENIED"}}`,
			KindUnknown, "PERMISSION_DENIED", "", "Permission 'iam.serviceAccounts.getAccessToken' denied"},
		{"IAM not found", 404, `{"error":{"code":404,"message":"Not found; Gaia id not found","status":"NOT_FOUND"}}`,
			KindUnknown, "NOT_FOUND", "", "Not found; Gaia id not found"},
		{"HTML 400", 400, `<html>oops</html>`, KindUnknown, "", "", ""},
		{"unknown OAuth code", 400, `{"error":"something_new"}`, KindUnknown, "something_new", "", ""},
		{"empty body", 401, ``, KindUnknown, "", "", ""},
		{"server_error 400", 400, `{"error":"server_error"}`, KindTransient, "server_error", "", ""},
		{"temporarily_unavailable 400", 400, `{"error":"temporarily_unavailable"}`, KindTransient, "temporarily_unavailable", "", ""},
		{"internal_failure 400", 400, `{"error":"internal_failure"}`, KindTransient, "internal_failure", "", ""},
		{"non-string description", 400, `{"error":"invalid_grant","error_description":{"detail":"x"}}`,
			KindInvalidGrant, "invalid_grant", "", ""},
		{"non-string subtype", 400, `{"error":"invalid_grant","error_subtype":7,"error_description":"expired"}`,
			KindInvalidGrant, "invalid_grant", "", "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := classifyResponse(tc.status, []byte(tc.body))
			if e.Kind != tc.wantKind || e.Code != tc.wantCode || e.Subtype != tc.wantSub ||
				e.Description != tc.wantDesc || e.StatusCode != tc.status {
				t.Errorf("classifyResponse(%d, %q) = %+v, want kind %v, code %q, subtype %q, description %q",
					tc.status, tc.body, *e, tc.wantKind, tc.wantCode, tc.wantSub, tc.wantDesc)
			}
		})
	}
}

func TestRefreshErrorIs(t *testing.T) {
	sentinels := map[ErrorKind]error{
		KindReauthRequired: ErrReauthRequired,
		KindAccessDenied:   ErrAccessDenied,
		KindInvalidGrant:   ErrInvalidGrant,
		KindTransient:      ErrTransient,
	}
	all := []error{ErrReauthRequired, ErrAccessDenied, ErrInvalidGrant, ErrTransient}
	for _, kind := range []ErrorKind{KindUnknown, KindReauthRequired, KindAccessDenied, KindInvalidGrant, KindTransient} {
		var err error = fmt.Errorf("wrapped: %w", &RefreshError{Kind: kind})
		for _, s := range all {
			if got, want := errors.Is(err, s), s == sentinels[kind]; got != want {
				t.Errorf("errors.Is(%v error, %v) = %v, want %v", kind, s, got, want)
			}
		}
		var re *RefreshError
		if !errors.As(err, &re) || re.Kind != kind {
			t.Errorf("errors.As(%v error) failed", kind)
		}
		if errors.Is(err, ErrCAADenied) {
			t.Errorf("errors.Is(%v error without a CAA description, ErrCAADenied) = true, want false", kind)
		}
	}
}

func TestRefreshErrorIsCAADenied(t *testing.T) {
	tests := []struct {
		name string
		err  *RefreshError
		want bool
	}{
		{"caa", &RefreshError{Kind: KindAccessDenied, Code: "access_denied", Description: "Account restricted"}, true},
		{"caa_longer_description", &RefreshError{Kind: KindAccessDenied, Code: "access_denied", Description: "Account restricted by policy"}, true},
		{"access_denied_other_description", &RefreshError{Kind: KindAccessDenied, Code: "access_denied", Description: "The user denied access"}, false},
		{"client_cert_rejected", &RefreshError{Kind: KindAccessDenied, Err: errors.New("remote error: tls: certificate required")}, false},
		{"invalid_grant_with_text", &RefreshError{Kind: KindInvalidGrant, Code: "invalid_grant", Description: "Account restricted"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := fmt.Errorf("wrapped: %w", tc.err)
			if got := errors.Is(err, ErrCAADenied); got != tc.want {
				t.Errorf("errors.Is(err, ErrCAADenied) = %v, want %v", got, tc.want)
			}
			if tc.want && !errors.Is(err, ErrAccessDenied) {
				t.Error("a CAA denial must also match ErrAccessDenied")
			}
		})
	}
}

func TestClassifyResponseCAADenied(t *testing.T) {
	err := classifyResponse(http.StatusBadRequest, []byte(`{"error":"access_denied","error_description":"Account restricted"}`))
	if !errors.Is(err, ErrCAADenied) || !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("classifyResponse() = %v, want an error matching ErrCAADenied and ErrAccessDenied", err)
	}
}

func TestRefreshErrorUnwrap(t *testing.T) {
	err := &RefreshError{Kind: KindTransient, Err: io.ErrUnexpectedEOF}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Error("errors.Is(err, io.ErrUnexpectedEOF) = false, want true")
	}
	if !errors.Is(err, ErrTransient) {
		t.Error("errors.Is(err, ErrTransient) = false, want true")
	}
}

func TestRefreshErrorText(t *testing.T) {
	e := &RefreshError{
		Kind: KindReauthRequired, Code: "invalid_grant", Subtype: "rapt_required",
		Description: "reauth related error", StatusCode: 400,
	}
	want := "oauth2lib: refresh failed (reauth required): invalid_grant (rapt_required): reauth related error [HTTP 400]"
	if got := e.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if e.String() != e.Error() {
		t.Errorf("String() = %q, want Error()", e.String())
	}
}

func TestRefreshErrorRedaction(t *testing.T) {
	desc := fmt.Sprintf("bad token %s, refresh %s, jwt %s", fakeAccessToken, fakeRefreshToken, fakeJWT)
	e := &RefreshError{
		Kind: KindUnknown, Description: desc + " " + strings.Repeat("x", 500), StatusCode: 400,
		Err: fmt.Errorf("transport saw %s", fakeAccessToken),
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("refresh", "err", e)
	for name, text := range map[string]string{"Error": e.Error(), "String": e.String(), "LogValue": logged.String()} {
		for _, secret := range []string{fakeAccessToken, fakeRefreshToken, fakeJWT} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains secret %q: %s", name, secret, text)
			}
		}
		if !strings.Contains(text, "[REDACTED]") {
			t.Errorf("%s has no [REDACTED] marker: %s", name, text)
		}
		if strings.Contains(text, strings.Repeat("x", 400)) {
			t.Errorf("%s was not shortened", name)
		}
	}
	if !strings.Contains(logged.String(), `"kind":"unknown"`) || !strings.Contains(logged.String(), `"status":400`) {
		t.Errorf("LogValue = %s, want kind and status attributes", logged.String())
	}
}

func TestErrorKindString(t *testing.T) {
	for kind, want := range map[ErrorKind]string{
		KindUnknown: "unknown", KindReauthRequired: "reauth required", KindAccessDenied: "access denied",
		KindInvalidGrant: "invalid grant", KindTransient: "transient", ErrorKind(99): "unknown",
	} {
		if got := kind.String(); got != want {
			t.Errorf("ErrorKind(%d).String() = %q, want %q", kind, got, want)
		}
	}
}

func TestDoRequestSuccess(t *testing.T) {
	srv := newFakeServer(t, fakeResponse{body: `{"access_token":"x","expires_in":3600}`})
	status, body, err := doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	if err != nil {
		t.Fatalf("doRequest() error = %v", err)
	}
	if status != 200 || string(body) != `{"access_token":"x","expires_in":3600}` {
		t.Errorf("doRequest() = %d, %s; want 200 and the response body", status, body)
	}
	if got := srv.forms[0].Get("grant_type"); got != "refresh_token" {
		t.Errorf("server got grant_type %q, want refresh_token", got)
	}
}

func TestDoRequestErrorResponse(t *testing.T) {
	srv := newFakeServer(t, fakeResponse{status: 400, body: `{"error":"invalid_grant","error_subtype":"rapt_required"}`})
	_, _, err := doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	if !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("doRequest() error = %v, want ErrReauthRequired", err)
	}
	var re *RefreshError
	if !errors.As(err, &re) || re.StatusCode != 400 {
		t.Errorf("doRequest() error = %v, want a *RefreshError with StatusCode 400", err)
	}
}

func TestDoRequestClosedConnection(t *testing.T) {
	srv := newFakeServer(t, fakeResponse{closeConn: true})
	_, _, err := doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("doRequest() error = %v, want ErrTransient", err)
	}
}

func TestDoRequestContextCanceled(t *testing.T) {
	srv := newFakeServer(t, fakeResponse{delay: time.Hour})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, _, err := doRequest(ctx, srv.Client(), newPost(t, srv.URL+"/token"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("doRequest() error = %v, want context.DeadlineExceeded", err)
	}
	var re *RefreshError
	if errors.As(err, &re) {
		t.Errorf("doRequest() returned %v, want the context error, not a RefreshError", re)
	}
}

func TestDoRequestClientCertRejected(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler reached without a client certificate")
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// srv.Client trusts the server's certificate but presents no client
	// certificate, so the server rejects the handshake.
	_, _, err := doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("doRequest() error = %v, want ErrAccessDenied", err)
	}
}

func TestDoRequestServerCertUntrusted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	client := &http.Client{Transport: &http.Transport{}}
	t.Cleanup(client.CloseIdleConnections)

	_, _, err := doRequest(t.Context(), client, newPost(t, srv.URL+"/token"))
	var re *RefreshError
	if !errors.As(err, &re) || re.Kind != KindUnknown {
		t.Fatalf("doRequest() error = %v, want a KindUnknown RefreshError", err)
	}
	if errors.Is(err, ErrTransient) {
		t.Error("a server certificate error must not be transient")
	}
}

func TestClassifyTransportErrorTLSAlerts(t *testing.T) {
	tests := []struct {
		alert uint8
		want  ErrorKind
	}{
		{42, KindAccessDenied},  // bad_certificate
		{43, KindAccessDenied},  // unsupported_certificate
		{44, KindAccessDenied},  // certificate_revoked
		{45, KindAccessDenied},  // certificate_expired
		{46, KindAccessDenied},  // certificate_unknown
		{48, KindAccessDenied},  // unknown_ca
		{49, KindAccessDenied},  // access_denied
		{116, KindAccessDenied}, // certificate_required
		{40, KindTransient},     // handshake_failure
		{80, KindTransient},     // internal_error
	}
	for _, tc := range tests {
		alert := tls.AlertError(tc.alert)
		t.Run(alert.Error(), func(t *testing.T) {
			// crypto/tls reports a remote alert as a *net.OpError with
			// Op "remote error" wrapping the alert.
			in := &net.OpError{Op: "remote error", Err: alert}
			err := classifyTransportError(t.Context(), in)
			var re *RefreshError
			if !errors.As(err, &re) || re.Kind != tc.want {
				t.Fatalf("classifyTransportError(%v) = %v, want kind %v", in, err, tc.want)
			}
		})
	}
}

func TestClassifyTransportErrorLocalAlert(t *testing.T) {
	// The same alert text sent by the client, not the server, is not a
	// client certificate rejection.
	in := &net.OpError{Op: "local error", Err: tls.AlertError(42)}
	err := classifyTransportError(t.Context(), in)
	var re *RefreshError
	if !errors.As(err, &re) || re.Kind != KindTransient {
		t.Fatalf("classifyTransportError(%v) = %v, want kind %v", in, err, KindTransient)
	}
}

func TestRefreshErrorRedactsCodeAndSubtype(t *testing.T) {
	e := &RefreshError{
		Kind: KindUnknown, Code: "code " + fakeAccessToken, Subtype: "sub " + fakeRefreshToken + " " + strings.Repeat("x", 500),
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("refresh", "err", e)
	for name, text := range map[string]string{"Error()": e.Error(), "slog": logged.String()} {
		if strings.Contains(text, fakeAccessToken) || strings.Contains(text, fakeRefreshToken) {
			t.Errorf("%s = %q, contains a token", name, text)
		}
		if strings.Contains(text, strings.Repeat("x", maxDescriptionLen+1)) {
			t.Errorf("%s = %q, want Subtype shortened to %d bytes", name, text, maxDescriptionLen)
		}
	}
}

func TestClassifyTransportErrorTimeouts(t *testing.T) {
	// A timeout set on the client, not the caller's context, is transient.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close
	client := &http.Client{Timeout: 50 * time.Millisecond}
	t.Cleanup(client.CloseIdleConnections)

	_, _, err := doRequest(t.Context(), client, newPost(t, srv.URL+"/token"))
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("doRequest() with http.Client.Timeout error = %v, want ErrTransient", err)
	}
	// A client timeout must not look like the caller's context ending.
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("doRequest() error = %v matches context.DeadlineExceeded, want it not to", err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("doRequest() error = %v, want a net.Error with Timeout() true", err)
	}

	// The same error with the caller's context done returns the context error.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := classifyTransportError(ctx, err); got != context.Canceled {
		t.Errorf("classifyTransportError(canceled ctx) = %v, want context.Canceled", got)
	}
}

func TestClassifyTransportErrorWrappedAccessDenied(t *testing.T) {
	in := fmt.Errorf("ecp signer: %w", ErrAccessDenied)
	err := classifyTransportError(t.Context(), in)
	var re *RefreshError
	if !errors.As(err, &re) || re.Kind != KindAccessDenied {
		t.Fatalf("classifyTransportError(%v) = %v, want kind %v", in, err, KindAccessDenied)
	}
	if errors.Is(err, ErrTransient) {
		t.Error("an error wrapping ErrAccessDenied must not be transient")
	}
}

func TestDoRequestClientCertCallbackDenied(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("handler reached without a client certificate")
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// The client trusts the server, but its certificate callback refuses to
	// provide a certificate, as an Enterprise Certificate Proxy might.
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return nil, fmt.Errorf("device not trusted: %w", ErrAccessDenied)
	}
	client := &http.Client{Transport: tr}
	t.Cleanup(client.CloseIdleConnections)

	_, _, err := doRequest(t.Context(), client, newPost(t, srv.URL+"/token"))
	var re *RefreshError
	if !errors.As(err, &re) || re.Kind != KindAccessDenied {
		t.Fatalf("doRequest() error = %v, want kind %v", err, KindAccessDenied)
	}
	if errors.Is(err, ErrTransient) {
		t.Error("a refused client certificate must not be transient")
	}
}

func TestClassifyResponseRetryableDescription(t *testing.T) {
	for _, body := range []string{
		`{"error_description":"internal_failure"}`,
		`{"error":"invalid_request","error_description":"temporarily_unavailable"}`,
	} {
		e := classifyResponse(400, []byte(body))
		if e.Kind != KindTransient {
			t.Errorf("classifyResponse(400, %s) kind = %v, want %v", body, e.Kind, KindTransient)
		}
	}
	e := classifyResponse(400, []byte(`{"error_subtype":"s","error_description":"something"}`))
	if e.Kind != KindUnknown || e.Subtype != "s" || e.Description != "something" {
		t.Errorf("classifyResponse without error = %+v, want KindUnknown with subtype and description kept", *e)
	}
}

func TestClassifyResponseRedactsFields(t *testing.T) {
	body := fmt.Sprintf(`{"error":"access_denied","error_subtype":"%s","error_description":"Account restricted; secret %s token %s"}`,
		fakeEncodedRT, fakeClientSecret, fakeAccessToken)
	e := classifyResponse(400, []byte(body))
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"Subtype": e.Subtype, "Description": e.Description, "%#v": fmt.Sprintf("%#v", e), "json": string(b),
	} {
		for _, secret := range []string{fakeEncodedRT, fakeClientSecret, fakeAccessToken} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains secret %q: %s", name, secret, text)
			}
		}
	}
	if !errors.Is(e, ErrCAADenied) {
		t.Errorf("classifyResponse() = %v, want it to still match ErrCAADenied after redaction", e)
	}
}

func TestSanitizeNewPatterns(t *testing.T) {
	for _, secret := range []string{fakeClientSecret, fakeEncodedRT, "1" + "%2f%2f0glowercase"} {
		if got := sanitize("value=" + secret + "&x=1"); strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("sanitize(%q) = %q, want the secret redacted", secret, got)
		}
	}
}

func TestDoRequestOversizedBody(t *testing.T) {
	big := strings.Repeat("a", maxResponseBody+1)
	srv := newFakeServer(t,
		fakeResponse{body: big},
		fakeResponse{status: 502, contentType: "text/html", body: big},
	)
	_, _, err := doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	var re *RefreshError
	if !errors.As(err, &re) || re.Kind != KindUnknown || re.StatusCode != 200 ||
		!strings.Contains(err.Error(), "response body exceeded") {
		t.Errorf("oversized 2xx: doRequest() error = %v, want a KindUnknown size-limit error with status 200", err)
	}
	_, _, err = doRequest(t.Context(), srv.Client(), newPost(t, srv.URL+"/token"))
	if !errors.Is(err, ErrTransient) {
		t.Errorf("oversized 502: doRequest() error = %v, want ErrTransient", err)
	}
}

func TestClassifyTransportErrorForeignContextErrors(t *testing.T) {
	// Context errors that did not come from the caller's ctx are transient
	// and no longer match the context sentinels.
	for _, in := range []error{
		fmt.Errorf("Post %q: %w", "https://example.com/token", context.DeadlineExceeded),
		fmt.Errorf("Post %q: %w", "https://example.com/token", context.Canceled),
	} {
		err := classifyTransportError(t.Context(), in)
		if !errors.Is(err, ErrTransient) {
			t.Errorf("classifyTransportError(%v) = %v, want ErrTransient", in, err)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			t.Errorf("classifyTransportError(%v) = %v, still matches a context sentinel", in, err)
		}
		if !strings.Contains(err.Error(), in.Error()) {
			t.Errorf("classifyTransportError(%v).Error() = %q, want the original message kept", in, err.Error())
		}
	}
	var netErr net.Error
	err := classifyTransportError(t.Context(), context.DeadlineExceeded)
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("classifyTransportError(DeadlineExceeded) = %v, want a timeout net.Error", err)
	}
}

func TestSanitizeKeepsUTF8Valid(t *testing.T) {
	s := strings.Repeat("a", maxDescriptionLen-1) + "é" + strings.Repeat("b", 10)
	got := sanitize(s)
	if !utf8.ValidString(got) {
		t.Errorf("sanitize() = %q, not valid UTF-8", got)
	}
	if !strings.HasSuffix(got, "...") || len(got) > maxDescriptionLen+3 {
		t.Errorf("sanitize() = %q, want it shortened to at most %d bytes plus \"...\"", got, maxDescriptionLen)
	}
}

func TestClassifyTransportErrorKindBeforeDetachingContext(t *testing.T) {
	// An error can wrap both a context error that didn't come from the
	// caller's ctx and a reason not to retry. The reason must win.
	for _, tc := range []struct {
		name string
		in   error
		want ErrorKind
	}{
		{"deadline and ErrAccessDenied",
			errors.Join(context.DeadlineExceeded, fmt.Errorf("ecp signer: %w", ErrAccessDenied)), KindAccessDenied},
		{"canceled and ErrAccessDenied",
			fmt.Errorf("signer: %w: %w", context.Canceled, ErrAccessDenied), KindAccessDenied},
		{"deadline and server certificate error",
			errors.Join(context.DeadlineExceeded, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), KindUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := classifyTransportError(t.Context(), tc.in)
			var re *RefreshError
			if !errors.As(err, &re) || re.Kind != tc.want {
				t.Fatalf("classifyTransportError(%v) = %v, want kind %v", tc.in, err, tc.want)
			}
			if errors.Is(err, ErrTransient) {
				t.Errorf("classifyTransportError(%v) = %v, must not be transient", tc.in, err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				t.Errorf("classifyTransportError(%v) = %v, still matches a context sentinel", tc.in, err)
			}
			if tc.want == KindAccessDenied && !errors.Is(err, ErrAccessDenied) {
				t.Errorf("classifyTransportError(%v) = %v, want it to match ErrAccessDenied", tc.in, err)
			}
			if !strings.Contains(err.Error(), tc.in.Error()) {
				t.Errorf("classifyTransportError(%v).Error() = %q, want the original message kept", tc.in, err.Error())
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Errorf("classifyTransportError(%v) = %v, must not report a timeout", tc.in, err)
			}
		})
	}

	// The certificate error is still there for errors.As.
	in := errors.Join(context.DeadlineExceeded, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}})
	var verifyErr *tls.CertificateVerificationError
	if err := classifyTransportError(t.Context(), in); !errors.As(err, &verifyErr) {
		t.Errorf("classifyTransportError(%v) = %v, want it to keep the *tls.CertificateVerificationError", in, err)
	}
}

// TestRedactByContext checks the patterns that match a secret by what is
// around it, for values with no recognizable shape.
func TestRedactByContext(t *testing.T) {
	const secret = "0pa-que_Value.123"
	redacted := []string{
		"Authorization: Bearer " + secret,
		"authorization: bearer " + secret + "==",
		"grant_type=refresh_token&refresh_token=" + secret + "&client_id=x",
		"client_secret=" + secret,
		"rapt=" + secret + " was rejected",
		"https://example.com/cb?access_token=" + secret + "&state=1",
		`id_token="` + secret + `"`,
		`{"error_description":"bad","rapt":"` + secret + `"}`,
		`{"client_secret" : "` + secret + `"}`,
		fmt.Sprintf("%q", `{"refresh_token":"`+secret+`"}`),
		"RAPT=" + secret,
		"jwt-bearer Bearer " + secret,
		`{"rapt":"abc\"` + secret + `"}`,
		`rapt="abc\"` + secret + `"`,
		fmt.Sprintf("%q", `{"rapt":"abc\"`+secret+`"}`),
		`{"client_secret":"\u0026` + secret + `"}`,
		fmt.Sprintf("%q", `{"client_secret":"\u0026`+secret+`"}`),
		`{"rapt":"` + secret + `\\"}`,
		`rapt="` + secret + `\"`,
	}
	for _, in := range redacted {
		if got := redact(in); strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
			t.Errorf("redact(%q) = %q, want the secret redacted", in, got)
		}
	}
	// Text that classification and callers depend on must stay as it is.
	kept := []string{
		"invalid_grant", "rapt_required", "invalid_rapt", "access_denied", "PERMISSION_DENIED",
		"Account restricted", "Token has been expired or revoked.",
		"token response has no access_token",
		"reauth related error (invalid_rapt)",
		"token_type=Bearer",
		"Invalid jwt-bearer assertion",
		"unsupported grant urn:ietf:params:oauth:grant-type:jwt-bearer was sent",
		`{"rapt":""}`,
	}
	for _, in := range kept {
		if got := redact(in); got != in {
			t.Errorf("redact(%q) = %q, want it unchanged", in, got)
		}
	}
}

// TestRedactWhole checks the exact output for inputs where a match could
// stop early and leave the end of a value in place.
func TestRedactWhole(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{name: "escaped_quote", in: `{"rapt":"abc\"def123456"}`, want: `{[REDACTED]}`},
		{name: "unicode_escape", in: `{"client_secret":"secret\u0026part2"}`, want: `{[REDACTED]}`},
		{name: "next_field_kept", in: `{"rapt":"abc\"def","other":"keep"}`, want: `{[REDACTED],"other":"keep"}`},
		{name: "quoted_json_backslash", in: fmt.Sprintf("%q", `{"rapt":"abc\\def123456"}`), want: `"{[REDACTED]}"`},
		{name: "bearer_known_token", in: "Authorization: Bearer ya29." + "abc", want: "Authorization: [REDACTED]"},
		{name: "grant_type_then_bearer", in: "grant-type:jwt-bearer Bearer tok123", want: "grant-type:jwt-bearer [REDACTED]"},
		{name: "saml2_grant_type", in: "grant-type:saml2-bearer Bearer tok123", want: "grant-type:saml2-bearer [REDACTED]"},
		{name: "other_hyphenated_bearer", in: "X-Bearer tok123", want: "X-[REDACTED]"},
		{name: "bearer_twice", in: "Bearer Bearer tok123", want: "[REDACTED]"},
		{name: "bearer_on_next_line", in: "Missing Bearer\nBearer tok123", want: "Missing [REDACTED]"},
		{name: "bearer_word_then_token", in: "Bearer bearer tok123 x", want: "[REDACTED] x"},
		{name: "bearer_as_form_value", in: "access_token=Bearer tok123&x=1", want: "[REDACTED]&x=1"},
		{name: "bearer_as_json_value", in: `{"access_token": "Bearer tok123"}`, want: `{"access_token": "[REDACTED]"}`},
		{name: "form_value_after_bearer", in: "Bearer rapt=tok123&x=1", want: "[REDACTED]&x=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := redact(tt.in); got != tt.want {
				t.Errorf("redact(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestClassifyResponseRedactsOverlaps checks the description when a pattern
// and a sent secret match overlapping text: neither may leave part of the
// other behind.
func TestClassifyResponseRedactsOverlaps(t *testing.T) {
	tests := []struct{ name, secret, desc, want string }{
		// A pattern matches only the start of the sent secret.
		{name: "bearer_colon", secret: "v1:tenant:super-secret", desc: "Authorization: Bearer v1:tenant:super-secret", want: "Authorization: [REDACTED]"},
		{name: "bearer_equals", secret: "part1=part2-secret", desc: "Authorization: Bearer part1=part2-secret", want: "Authorization: [REDACTED]"},
		{name: "form_ampersand", secret: "my&secret&value123", desc: "client_secret=my&secret&value123", want: "[REDACTED]"},
		{name: "refresh_token_prefix_inside", secret: "abc1//def-secret", desc: "sent abc1//def-secret", want: "sent [REDACTED]"},
		// The sent secret is inside a longer token that a pattern matches.
		{name: "inside_bearer_token", secret: "mysecret1", desc: "Authorization: Bearer tok_mysecret1_rest", want: "Authorization: [REDACTED]"},
		{name: "inside_access_token", secret: "mysecret1", desc: "invalid ya29." + "a0Abc_mysecret1_xyz", want: "invalid [REDACTED]"},
		{name: "inside_form_value", secret: "mysecret1", desc: "rapt=abc_mysecret1_rest&x=1", want: "[REDACTED]&x=1"},
		{name: "twice_in_a_row", secret: "mysecret1", desc: "got mysecret1mysecret1 twice", want: "got [REDACTED][REDACTED] twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"error":"invalid_grant","error_description":%q}`, tt.desc)
			e := classifyResponse(400, []byte(body), tt.secret)
			if e.Description != tt.want || e.Kind != KindInvalidGrant {
				t.Errorf("classifyResponse(400, %s, %q) = kind %v, description %q; want %v, %q", body, tt.secret, e.Kind, e.Description, KindInvalidGrant, tt.want)
			}
		})
	}
}

// TestClassifyResponseKindIgnoresSecrets checks that the kind comes from what
// the server sent, even if a sent secret has the same text as an error code.
func TestClassifyResponseKindIgnoresSecrets(t *testing.T) {
	const (
		body   = `{"error":"invalid_grant","error_subtype":"rapt_required"}`
		secret = "rapt_required"
	)
	e := classifyResponse(400, []byte(body), secret)
	if e.Kind != KindReauthRequired || e.Subtype != "[REDACTED]" {
		t.Errorf("classifyResponse(400, %s, %q) = kind %v, subtype %q; want %v, %q", body, secret, e.Kind, e.Subtype, KindReauthRequired, "[REDACTED]")
	}
}

func TestScrubSecrets(t *testing.T) {
	const (
		rapt   = "secret-rapt-value"
		legacy = "legacy/client+secret"
	)
	cause := errors.New("proxy refused " + rapt)
	in := &RefreshError{
		Kind:        KindInvalidGrant,
		Code:        "invalid_grant " + rapt,
		Subtype:     legacy,
		Description: "sent " + url.QueryEscape(legacy) + " and " + rapt + rapt,
		StatusCode:  400,
		Err:         fmt.Errorf("round trip: %w", cause),
	}
	err := scrubSecrets(in, rapt, legacy, "", "short")
	re, ok := err.(*RefreshError)
	if !ok || re != in {
		t.Fatalf("scrubSecrets() = %#v, want the same *RefreshError", err)
	}
	want := RefreshError{
		Kind:        KindInvalidGrant,
		Code:        "invalid_grant [REDACTED]",
		Subtype:     "[REDACTED]",
		Description: "sent [REDACTED] and [REDACTED][REDACTED]",
		StatusCode:  400,
	}
	if re.Kind != want.Kind || re.Code != want.Code || re.Subtype != want.Subtype || re.Description != want.Description || re.StatusCode != want.StatusCode {
		t.Errorf("scrubSecrets() = %+v, want fields %+v", re, want)
	}
	if got, want := re.Err.Error(), "round trip: proxy refused [REDACTED]"; got != want {
		t.Errorf("Err.Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Error("errors.Is(err, cause) = false, want the original error kept in the chain")
	}
	if !errors.Is(err, ErrInvalidGrant) {
		t.Error("errors.Is(err, ErrInvalidGrant) = false, want the kind unchanged")
	}
}

func TestScrubSecretsLeavesOtherErrorsAlone(t *testing.T) {
	plain := errors.New("context canceled near secret-rapt-value")
	if got := scrubSecrets(plain, "secret-rapt-value"); got != plain {
		t.Errorf("scrubSecrets(non-RefreshError) = %v, want the same error", got)
	}
	if got := scrubSecrets(nil, "secret-rapt-value"); got != nil {
		t.Errorf("scrubSecrets(nil) = %v, want nil", got)
	}
	// Short values are not replaced, and an unchanged Err is not rewrapped.
	cause := errors.New("short and sweet")
	re := &RefreshError{Kind: KindUnknown, Description: "a short text", Err: cause}
	scrubSecrets(re, "short", "")
	if re.Description != "a short text" || re.Err != cause {
		t.Errorf("scrubSecrets() with short values = %+v, want it unchanged", re)
	}
	scrubSecrets(re, "not-in-the-text")
	if re.Err != cause {
		t.Errorf("scrubSecrets() rewrapped Err = %v, want the original", re.Err)
	}
}

// TestScrubSecretsRedactsErrByPattern checks that scrubSecrets redacts
// the Err text where only a pattern matches, whatever secrets it is given.
func TestScrubSecretsRedactsErrByPattern(t *testing.T) {
	for _, tt := range []struct {
		name    string
		secrets []string
	}{
		{name: "secret_not_in_text", secrets: []string{"not-in-the-text"}},
		{name: "no_usable_secrets", secrets: []string{"short", ""}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cause := &url.Error{Op: "Post", URL: "https://oauth2.googleapis.com/token?rapt=raptvalue123&x=1", Err: errors.New("proxy said Bearer tok123")}
			re := &RefreshError{Kind: KindTransient, Err: cause}
			scrubSecrets(re, tt.secrets...)
			const want = `Post "https://oauth2.googleapis.com/token?[REDACTED]&x=1": proxy said [REDACTED]`
			if got := re.Err.Error(); got != want {
				t.Errorf("scrubSecrets(re, %q...): Err.Error() = %q, want %q", tt.secrets, got, want)
			}
			if !errors.Is(re, cause) {
				t.Errorf("scrubSecrets(re, %q...): errors.Is(re, cause) = false, want the original error kept in the chain", tt.secrets)
			}
		})
	}
}

// TestScrubSecretsLongestFirst checks that a value that starts with another
// one is replaced whole.
func TestScrubSecretsLongestFirst(t *testing.T) {
	re := &RefreshError{Description: "got abcdefgh-and-more"}
	scrubSecrets(re, "abcdefgh", "abcdefgh-and-more")
	if re.Description != "got [REDACTED]" {
		t.Errorf("Description = %q, want %q", re.Description, "got [REDACTED]")
	}
}
