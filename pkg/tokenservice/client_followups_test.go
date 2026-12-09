// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"context"
	"net/http"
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
