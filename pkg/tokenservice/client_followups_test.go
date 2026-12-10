// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCloneTransport_WrappedDefaultReturnsTypedError(t *testing.T) {
	// Given: a process-wide wrapper, restored before other tests run.
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = clientRoundTripper(original.RoundTrip)
	// When / Then: unsupported material is an error, not a panic.
	require.NotPanics(t, func() {
		transport, err := cloneTransport(nil)
		require.Nil(t, transport)
		require.ErrorIs(t, err, ErrTLSClientMaterial)
	})
	_, certPath, keyPath := writeServiceIdentityCertFiles(t, "metadata-service")
	client := NewServiceClientWithOptions("https://tokensmith.test", "service", "id", "instance", "cluster", WithTargetService("target"), WithServiceIdentityCertKey(certPath, keyPath), WithHTTPClient(&http.Client{Timeout: time.Second}))
	require.ErrorIs(t, client.Initialize(context.Background()), ErrTLSClientMaterial)
	http.DefaultTransport = original
	defaultClone, err := cloneTransport(nil)
	require.NoError(t, err)
	require.NotSame(t, original, defaultClone)
	explicit := &http.Transport{MaxIdleConns: 17}
	explicitClone, err := cloneTransport(explicit)
	require.NoError(t, err)
	require.NotSame(t, explicit, explicitClone)
	require.Equal(t, 17, explicitClone.MaxIdleConns)
}

type lifecycleEntryContext struct {
	context.Context
	entered chan struct{}
	release chan struct{}
	first   atomic.Bool
}

func (c *lifecycleEntryContext) Err() error {
	if c.first.CompareAndSwap(false, true) {
		close(c.entered)
		<-c.release
	}
	return c.Context.Err()
}

func TestServiceClientForceRefresh_JoiningConditionalNoopStillRotates(t *testing.T) {
	// Given: the conditional caller observes stale state before entering the gate.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		require.NoError(t, r.ParseForm())
		require.Equal(t, GrantTypeRefreshTokenRFC8693, r.FormValue("grant_type"))
		require.NoError(t, writeLifecycleToken(w, "same-access", "new-refresh"))
	}))
	t.Cleanup(server.Close)
	client := newTerminallyExpiredServiceClient(t, server.URL, "", "")
	client.refreshExpiresAt = time.Now().Add(time.Hour)
	ownerWaiting := make(chan struct{})
	entry := &lifecycleEntryContext{Context: &observingContext{Context: ctx, observedDone: ownerWaiting}, entered: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(entry.release) })
	t.Cleanup(release)
	conditionalDone, forcedDone := make(chan error, 1), make(chan error, 2)
	go func() { conditionalDone <- client.RefreshTokenIfNeeded(entry) }()
	waitForLifecycle(t, entry.entered, "outer stale check")
	client.mu.Lock()
	unlock := sync.OnceFunc(client.mu.Unlock)
	defer unlock()
	client.token.ExpiresAt = time.Now().Add(time.Hour)
	release()
	waitForLifecycle(t, ownerWaiting, "conditional owner waiting")
	for range 2 {
		joined := make(chan struct{})
		go func() { forcedDone <- client.ForceRefresh(&observingContext{Context: ctx, observedDone: joined}) }()
		waitForLifecycle(t, joined, "forced waiter joined")
	}
	// When: the inner check observes fresh state with forced waiters attached.
	unlock()
	require.NoError(t, waitForLifecycle(t, conditionalDone, "conditional result"))
	for range 2 {
		require.NoError(t, waitForLifecycle(t, forcedDone, "forced result"))
	}
	// Then: a forced waiter must have caused real refresh work.
	require.Equal(t, int32(1), requests.Load())
	require.Equal(t, uint64(1), client.Stats().RefreshSuccesses)
}
