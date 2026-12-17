/*

Copyright 2020 The Vouch Proxy Authors.
Use of this source code is governed by The MIT License (MIT) that
can be found in the LICENSE file. Software distributed under The
MIT License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES
OR CONDITIONS OF ANY KIND, either express or implied.

*/

package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vouch/vouch-proxy/pkg/cfg"
	"github.com/vouch/vouch-proxy/pkg/structs"
	"golang.org/x/oauth2"
)

type stubProvider struct {
	user structs.User
}

func (stubProvider) Configure() {}

func (p stubProvider) GetUserInfo(_ *http.Request, user *structs.User, _ *structs.CustomClaims, _ *structs.PTokens, _ ...oauth2.AuthCodeOption) error {
	*user = p.user
	return nil
}

func TestCallbackHandlerDocumentRoot(t *testing.T) {
	handlerL := http.HandlerFunc(LoginHandler)
	handlerA := http.HandlerFunc(CallbackHandler)

	tests := []struct {
		name       string
		configFile string
		wantcode   int
	}{
		{"should have URL that begins with DocumentRoot", "/config/testing/handler_login_url_document_root.yml", http.StatusFound},
		{"should have URL that does not begin with DocumentRoot", "/config/testing/handler_login_url.yml", http.StatusFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setUp(tt.configFile)

			// first make a request of /login to set the session cookie
			reqLogin, err := http.NewRequest("GET", cfg.Cfg.DocumentRoot+"/login?url=http://myapp.example.com/logout", nil)
			reqLogin.Header.Set("Host", "my.example.com")
			if err != nil {
				t.Fatal(err)
			}
			rrL := httptest.NewRecorder()
			handlerL.ServeHTTP(rrL, reqLogin)

			// grab the state from the session cookie to
			session, err := sessstore.Get(reqLogin, cfg.Cfg.Session.Name)
			state := session.Values["state"].(string)
			if err != nil {
				t.Fatal(err)
			}

			// now mimic an IdP returning the state variable back to us
			reqAuth, err := http.NewRequest("GET", cfg.Cfg.DocumentRoot+"/auth?state="+state, nil)
			reqAuth.Header.Set("Host", "my.example.com")
			if err != nil {
				t.Fatal(err)
			}
			// transfer the cookie from rrL to reqAuth
			rrA := httptest.NewRecorder()

			handlerA.ServeHTTP(rrA, reqAuth)
			if rrA.Code != tt.wantcode {
				t.Errorf("LoginHandler() status = %v, want %v", rrA.Code, tt.wantcode)
			}

			// confirm the requst to $DocumentRoot/auth is redirected to $DocumentRoot/auth/$state
			redirectURL, err := url.Parse(rrA.Header()["Location"][0])
			if err != nil {
				t.Fatal(err)
			}
			assert.Equal(t, fmt.Sprintf("%s/auth/%s/", cfg.Cfg.DocumentRoot, state), redirectURL.Path)

		})
	}
}

func TestAuthStateHandlerClearsSessionCookieWithMatchingPath(t *testing.T) {
	tests := []struct {
		name       string
		configFile string
	}{
		{"without DocumentRoot", "/config/testing/handler_login_url.yml"},
		{"with DocumentRoot", "/config/testing/handler_login_url_document_root.yml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setUp(tt.configFile)
			cfg.Cfg.AllowAllUsers = true
			provider = stubProvider{
				user: structs.User{
					Username: "alice@example.com",
					Email:    "alice@example.com",
				},
			}

			requestedURL := "http://myapp.example.com/app"

			// 1. /login sets VouchSession scoped to $DocumentRoot/auth/$state/
			reqLogin, err := http.NewRequest("GET", cfg.Cfg.DocumentRoot+"/login?url="+requestedURL, nil)
			require.NoError(t, err)
			reqLogin.Host = "vouch.example.com"
			rrLogin := httptest.NewRecorder()
			LoginHandler(rrLogin, reqLogin)
			require.Equal(t, http.StatusFound, rrLogin.Code)

			var sessionCookie *http.Cookie
			for _, c := range rrLogin.Result().Cookies() {
				if c.Name == cfg.Cfg.Session.Name {
					sessionCookie = c
					break
				}
			}
			require.NotNil(t, sessionCookie, "expected session cookie from /login")

			session, err := sessstore.Get(reqLogin, cfg.Cfg.Session.Name)
			require.NoError(t, err)
			state, ok := session.Values["state"].(string)
			require.True(t, ok)
			require.NotEmpty(t, state)
			expectedPath := fmt.Sprintf("%s/auth/%s/", cfg.Cfg.DocumentRoot, state)
			assert.Equal(t, expectedPath, sessionCookie.Path)

			// 2. /auth/{state}/ validates state, issues JWT, and deletes VouchSession at the exact same Path
			reqState, err := http.NewRequest("GET", expectedPath+"?code=testcode&state="+state, nil)
			require.NoError(t, err)
			reqState.Host = "vouch.example.com"
			reqState.AddCookie(sessionCookie)
			rrState := httptest.NewRecorder()
			AuthStateHandler(rrState, reqState)

			require.Equal(t, http.StatusFound, rrState.Code)
			assert.Equal(t, requestedURL, rrState.Header().Get("Location"))

			var clearedSession *http.Cookie
			for _, c := range rrState.Result().Cookies() {
				if c.Name == cfg.Cfg.Session.Name {
					clearedSession = c
					break
				}
			}
			require.NotNil(t, clearedSession, "expected session clearing Set-Cookie header")
			assert.Equal(t, expectedPath, clearedSession.Path, "deleted session cookie Path must match created Path")
			assert.Less(t, clearedSession.MaxAge, 0, "deleted session cookie must have negative MaxAge")
		})
	}
}

func TestAuthStateHandler(t *testing.T) {
	type args struct {
		w http.ResponseWriter
		r *http.Request
	}
	tests := []struct {
		name string
		args args
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			AuthStateHandler(tt.args.w, tt.args.r)
		})
	}
}
