package deviceauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type logoutProvider struct {
	Provider
	revoke func(string) error
}

func (p logoutProvider) Revoke(_ context.Context, access string) error {
	return p.revoke(access)
}

func TestLogoutHTTPRevocationResult(t *testing.T) {
	for _, tc := range []struct {
		name      string
		revokeErr error
		event     string
	}{
		{"revoked", nil, "logout"},
		{"revocation failed", errors.New("sensitive upstream error with access-secret"), "logout_revoke_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := setup(t)
			session, err := x.login(t)
			if err != nil {
				t.Fatal(err)
			}
			revokes := 0
			x.a.provider = logoutProvider{
				Provider: x.f,
				revoke: func(access string) error {
					revokes++
					if access != "access-secret" {
						t.Error("revocation received the wrong access token")
					}
					return tc.revokeErr
				},
			}
			call := func(path, bearer string, status int, body string) {
				t.Helper()
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
				req.Header.Set("Content-Type", "application/json")
				if bearer != "" {
					req.Header.Set("Authorization", "Bearer "+bearer)
				}
				w := httptest.NewRecorder()
				x.a.ServeHTTP(w, req)
				if w.Code != status || strings.TrimSpace(w.Body.String()) != body {
					t.Fatalf("%s returned status %d, want %d with the expected JSON body", path, w.Code, status)
				}
			}

			const denied = `{"error":"authorization_failed"}`
			auditsBeforeLogout := len(x.audit)
			if auditsBeforeLogout == 0 {
				t.Fatal("missing login audit event")
			}
			call("/device-auth/logout", "", http.StatusUnauthorized, denied)
			call("/device-auth/logout", session.Renewal, http.StatusOK, `{"status":"logged_out"}`)
			call("/device-auth/renew", session.Renewal, http.StatusUnauthorized, denied)
			call("/device-auth/logout", session.Renewal, http.StatusUnauthorized, denied)
			if revokes != 1 {
				t.Fatalf("revocation was attempted %d times, want 1", revokes)
			}
			if len(x.audit) != auditsBeforeLogout+1 {
				t.Fatal("expected one logout audit event")
			}
			want := x.audit[auditsBeforeLogout-1]
			want.Event = tc.event
			want.At = x.now.Unix()
			if got := x.audit[auditsBeforeLogout]; got != want {
				t.Fatal("logout audit differed from the expected outcome and verified session metadata")
			}
		})
	}
}
