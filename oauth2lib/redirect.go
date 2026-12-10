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
	"errors"
	"net/http"
)

// maxRedirects is net/http's default limit, applied when the caller's client
// has no CheckRedirect of its own.
const maxRedirects = 10

// redirectGuard returns a shallow copy of c that never follows a redirect to
// a different scheme or host than the original request's, whatever the
// status code. Token requests carry credentials, and net/http would resend
// them on such a redirect:
//
//   - the body (refresh_token, client_secret, rapt, the JWT assertion) on a
//     307 or 308, which replays the POST;
//   - the Authorization header (the impersonation source token) on any
//     redirect, including 301, 302 and 303, when the new host has the same
//     hostname or is a subdomain, even if the scheme changes from https to
//     http or the port differs.
//
// The redirect response is returned instead, and Token reports it as a
// *RefreshError with its status code.
//
// Hosts are compared as written in the URL, including any port, so
// "example.com" and "example.com:443" count as different. That is stricter
// than the same-origin rule of RFC 6454, on purpose: it fails closed, and
// Google's token and IAM endpoints aren't expected to redirect.
//
// The check runs before c.CheckRedirect, so a caller's policy cannot allow a
// redirect to another scheme or host, and the redirect response is returned
// instead of any error the caller's policy would give. Other redirects are
// left to c.CheckRedirect, or to net/http's limit of 10 redirects when it is
// nil. c itself is not modified.
func redirectGuard(c *http.Client) *http.Client {
	cc := *c
	next := c.CheckRedirect
	cc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		orig := via[0].URL
		if req.URL.Scheme != orig.Scheme || !equalFoldASCII(req.URL.Host, orig.Host) {
			return http.ErrUseLastResponse
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= maxRedirects {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cc
}

// equalFoldASCII reports whether a and b are equal ignoring ASCII case.
// Unlike strings.EqualFold, it doesn't fold other Unicode characters (such
// as the Kelvin sign, which strings.EqualFold treats as "k"), so two hosts
// match only if they are the same apart from ASCII letter case.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
