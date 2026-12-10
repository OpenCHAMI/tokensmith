// Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type lifecycleOperation struct {
	done   chan struct{}
	err    error
	forced bool
}

var errLifecycleNoop = errors.New("lifecycle conditional no-op")

func (c *ServiceClient) runTokenLifecycle(ctx context.Context) error {
	return c.runLifecycle(ctx, c.requestLifecycleToken)
}

func (c *ServiceClient) runConditionalTokenLifecycle(ctx context.Context) error {
	if !c.accessTokenNeedsRefresh() {
		return nil
	}
	err := c.runLifecycleRequest(ctx, func(operationContext context.Context) error {
		if !c.accessTokenNeedsRefresh() {
			return errLifecycleNoop
		}
		return c.requestLifecycleToken(operationContext)
	}, false)
	if errors.Is(err, errLifecycleNoop) {
		return nil
	}
	return err
}

func (c *ServiceClient) runLifecycle(ctx context.Context, request func(context.Context) error) error {
	return c.runLifecycleRequest(ctx, request, true)
}

func (c *ServiceClient) runLifecycleRequest(ctx context.Context, request func(context.Context) error, forced bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	op, owner := c.joinLifecycle(forced)
	if owner {
		operationContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.lifecycleTimeout)
		go func() {
			defer cancel()
			c.finishLifecycle(operationContext, op, request(operationContext))
		}()
	}
	return c.waitForLifecycle(ctx, op)
}

func (c *ServiceClient) joinLifecycle(forced bool) (*lifecycleOperation, bool) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	if c.lifecycle != nil {
		c.lifecycle.forced = c.lifecycle.forced || forced
		return c.lifecycle, false
	}

	op := &lifecycleOperation{done: make(chan struct{}), forced: forced}
	c.lifecycle = op
	return op, true
}

func (c *ServiceClient) waitForLifecycle(ctx context.Context, op *lifecycleOperation) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-op.done:
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	return op.err
}

func (c *ServiceClient) finishLifecycle(ctx context.Context, op *lifecycleOperation, err error) {
	c.lifecycleMu.Lock()
	// Promote a conditional no-op before publishing it to any forced waiters.
	if errors.Is(err, errLifecycleNoop) && op.forced {
		c.lifecycleMu.Unlock()
		err = c.requestLifecycleToken(ctx)
		c.lifecycleMu.Lock()
	}
	if !errors.Is(err, errLifecycleNoop) {
		c.recordLifecycleResult(err)
	}
	op.err = err
	close(op.done)
	if c.lifecycle == op {
		c.lifecycle = nil
	}
	c.lifecycleMu.Unlock()
}

func (c *ServiceClient) requestLifecycleToken(ctx context.Context) error {
	c.mu.RLock()
	hasRefreshToken := strings.TrimSpace(c.refreshToken) != ""
	refreshExpiresAt := c.refreshExpiresAt
	c.mu.RUnlock()

	if hasRefreshToken {
		if !refreshExpiresAt.IsZero() && time.Now().After(refreshExpiresAt) {
			certPath := c.currentServiceIdentityCertPath()
			keyPath := c.currentServiceIdentityKeyPath()
			if certPath != "" && keyPath != "" {
				if err := c.requestServiceIdentitySession(ctx, certPath, keyPath); err != nil {
					return fmt.Errorf("service identity reauthentication: %w", err)
				}
				return nil
			}
			return ErrRefreshTokenExpired
		}
		if err := c.requestServiceToken(ctx, "refresh"); err != nil {
			if !isTerminalRefreshGrantError(err) {
				return err
			}
			certPath := c.currentServiceIdentityCertPath()
			keyPath := c.currentServiceIdentityKeyPath()
			if certPath == "" || keyPath == "" {
				return err
			}
			if err := c.requestServiceIdentitySession(ctx, certPath, keyPath); err != nil {
				return fmt.Errorf("service identity reauthentication: %w", err)
			}
		}
		return nil
	}

	if certPath, keyPath, configured := c.serviceIdentityPaths(); configured {
		if err := validateServiceIdentityMaterial(certPath, keyPath); err != nil {
			return err
		}
		return c.requestServiceIdentitySession(ctx, certPath, keyPath)
	}

	return c.requestServiceToken(ctx, "bootstrap")
}

func isTerminalRefreshGrantError(err error) bool {
	var requestErr *tokenRequestError
	return errors.As(err, &requestErr) && requestErr.status == http.StatusBadRequest && !requestErr.truncated && requestErr.oauthCode == "invalid_grant"
}
