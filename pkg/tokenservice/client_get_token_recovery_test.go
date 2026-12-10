// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestServiceClientGetToken_ReacquiresAfterDownstreamUnauthorized(t *testing.T) {
	// Given: a downstream rejects the still-fresh initial access token.
	var issued atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := issued.Add(1)
		require.NoError(t, r.ParseForm())
		if count == 2 {
			require.Equal(t, GrantTypeRefreshTokenRFC8693, r.FormValue("grant_type"))
		}
		require.NoError(t, writeLifecycleToken(w, fmt.Sprintf("access-%d", count), "refresh"))
	}))
	t.Cleanup(issuer.Close)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access-2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := NewServiceClientWithOptions(issuer.URL, "service", "id", "instance", "cluster", WithBootstrapToken("bootstrap"), WithTargetService("target"))
	require.NoError(t, client.Initialize(ctx))
	require.ErrorContains(t, client.CallTargetService(ctx, target.URL), "status=401")
	// When: the caller explicitly reacquires after a downstream denial.
	require.NoError(t, client.GetToken(ctx))
	// Then: the retry uses the new token despite the old token's fresh expiry.
	require.NoError(t, client.CallTargetService(ctx, target.URL))
	require.Equal(t, int32(2), issued.Load())
}
