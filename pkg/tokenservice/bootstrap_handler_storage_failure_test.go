// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBootstrapHandler_PrecommitFailureRemainsRetryable(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(map[bool]string{false: "write", true: "joined denial and IO"}[mixed], func(t *testing.T) {
			// Given: a real policy and a pre-commit filesystem fault.
			logs := useSynchronizedTestLogger(t)
			svc, token := newRFC8693HandlerTestService(t)
			original := renameAtomicJSONFile
			t.Cleanup(func() { renameAtomicJSONFile = original })
			renameAtomicJSONFile = func(*storeRoot, string, string) error {
				err := errors.New("private/path secret write failure")
				if mixed {
					return errors.Join(ErrBootstrapTokenConsumed, err)
				}
				return err
			}
			// When: the valid credential encounters the fault repeatedly.
			for range replayMaxAttempts + 1 {
				response := httptest.NewRecorder()
				svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
				require.Equal(t, http.StatusInternalServerError, response.Code)
				require.Contains(t, response.Body.String(), `"error":"server_error"`)
				require.NotContains(t, response.Body.String(), "private/path")
				require.NotContains(t, response.Body.String(), token)
				require.NotContains(t, response.Body.String(), "access_token")
			}
			// Then: no authentication penalty, and restoration permits the same credential.
			require.Empty(t, svc.replayLimiter.attempts)
			require.NotContains(t, logs.String(), `"audit_event":`)
			renameAtomicJSONFile = original
			response := httptest.NewRecorder()
			svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
			require.Equal(t, http.StatusOK, response.Code)
		})
	}
}

func TestBootstrapHandler_LookupFailureIsNotCredentialDenial(t *testing.T) {
	// Given: an uncached policy file that cannot be decoded.
	svc, token := newRFC8693HandlerTestService(t)
	hash := HashBootstrapToken(token)
	delete(svc.bootstrapTokenStore.policies, hash)
	require.NoError(t, os.WriteFile(filepath.Join(svc.bootstrapTokenStore.storePath, hash+".json"), []byte("not JSON"), 0o600))
	// When
	response := httptest.NewRecorder()
	svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
	// Then
	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.Empty(t, svc.replayLimiter.attempts)
}

func TestBootstrapHandler_UnknownCredentialStillPenalized(t *testing.T) {
	// Given
	svc, _ := newRFC8693HandlerTestService(t)
	// When
	response := httptest.NewRecorder()
	svc.OAuthTokenHandler(response, bootstrapExchangeRequest("unknown"))
	// Then
	require.Equal(t, http.StatusBadRequest, response.Code)
	require.Contains(t, response.Body.String(), `"error":"invalid_grant"`)
	require.Len(t, svc.replayLimiter.attempts, 1)
}

func TestBootstrapHandler_LockFailureRemainsRetryable(t *testing.T) {
	// Given: the lock path cannot be opened as a file, regardless of process UID.
	svc, token := newRFC8693HandlerTestService(t)
	lockPath := filepath.Join(svc.bootstrapTokenStore.storePath, ".store.lock")
	require.NoError(t, os.Rename(lockPath, lockPath+".saved"))
	require.NoError(t, os.Mkdir(lockPath, 0o700))
	// When
	response := httptest.NewRecorder()
	svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
	// Then: restoring the lock allows the same credential to succeed.
	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.Empty(t, svc.replayLimiter.attempts)
	require.NoError(t, os.Remove(lockPath))
	require.NoError(t, os.Rename(lockPath+".saved", lockPath))
	retry := httptest.NewRecorder()
	svc.OAuthTokenHandler(retry, bootstrapExchangeRequest(token))
	require.Equal(t, http.StatusOK, retry.Code)
}

func TestBootstrapHandler_KnownDenialsRetainPenalties(t *testing.T) {
	for _, name := range []string{"consumed", "expired"} {
		t.Run(name, func(t *testing.T) {
			// Given
			svc, token := newRFC8693HandlerTestService(t)
			policy, err := svc.bootstrapTokenStore.GetPolicy(HashBootstrapToken(token))
			require.NoError(t, err)
			now := time.Now().Add(-time.Minute)
			if name == "consumed" {
				policy.ConsumedAt = &now
			} else {
				policy.ExpiresAt = now
			}
			require.NoError(t, svc.bootstrapTokenStore.UpdatePolicy(policy))
			// When
			response := httptest.NewRecorder()
			svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
			// Then
			require.Equal(t, http.StatusBadRequest, response.Code)
			require.Contains(t, response.Body.String(), `"error":"invalid_grant"`)
			if name == "consumed" {
				require.Len(t, svc.replayLimiter.attempts, 1)
			} else {
				require.Empty(t, svc.replayLimiter.attempts)
			}
		})
	}
}

func TestBootstrapHandler_CommittedWarningStillIssuesTokens(t *testing.T) {
	// Given: consumption commits before a directory-close warning.
	svc, token := newRFC8693HandlerTestService(t)
	original := openAtomicJSONDir
	t.Cleanup(func() { openAtomicJSONDir = original })
	openAtomicJSONDir = func(root *storeRoot) (directorySyncer, error) {
		if root == svc.bootstrapTokenStore.root {
			return failingDirectory{closeErr: errors.New("directory close failed")}, nil
		}
		return original(root)
	}
	// When
	response := httptest.NewRecorder()
	svc.OAuthTokenHandler(response, bootstrapExchangeRequest(token))
	// Then
	require.Equal(t, http.StatusOK, response.Code)
	require.Contains(t, response.Body.String(), `"access_token":`)
}
