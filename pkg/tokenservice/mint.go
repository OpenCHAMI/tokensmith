// Copyright © 2025 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package tokenservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/openchami/tokensmith/pkg/token"
)

// MintServiceToken generates a service-to-service token.
func (s *TokenService) MintServiceToken(ctx context.Context, serviceID, targetService string, scopes []string) (string, error) {
	if serviceID == "" {
		return "", errors.New("service ID cannot be empty")
	}
	if targetService == "" {
		return "", errors.New("target service cannot be empty")
	}

	now := time.Now()
	expiresAt := now.Add(time.Hour)
	claims := &token.TSClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.Issuer,
			Subject:   serviceID,
			Audience:  []string{targetService},
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		ClusterID:   s.ClusterID,
		OpenCHAMIID: s.OpenCHAMIID,
		Scope:       scopes,
		AuthLevel:   "IAL2",
		AuthFactors: 2,
		AuthMethods: []string{"service", "certificate"},
		SessionID:   fmt.Sprintf("service-%s-%d", serviceID, now.UnixNano()),
		SessionExp:  expiresAt.Unix(),
		AuthEvents:  []string{"service_auth"},
	}

	return s.TokenManager.GenerateToken(claims)
}

// MintRefreshToken creates a short-lived one-time refresh token used to obtain
// the next service token from /oauth/token using grant_type=refresh_token.
func (s *TokenService) MintRefreshToken(ctx context.Context, serviceID, targetService string, scopes []string, ttl time.Duration) (string, error) {
	if serviceID == "" {
		return "", errors.New("service ID cannot be empty")
	}
	if targetService == "" {
		return "", errors.New("target service cannot be empty")
	}
	if ttl <= 0 {
		return "", errors.New("ttl must be greater than zero")
	}

	now := time.Now()
	claims := &token.TSClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.Issuer,
			Subject:   serviceID,
			Audience:  []string{RefreshAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
		},
		ClusterID:   s.ClusterID,
		OpenCHAMIID: s.OpenCHAMIID,
		Scope:       append([]string(nil), scopes...),
		AuthLevel:   "IAL2",
		AuthFactors: 2,
		AuthMethods: []string{"refresh", "service"},
		SessionID:   fmt.Sprintf("refresh-%s-%d", serviceID, now.UnixNano()),
		SessionExp:  now.Add(ttl).Unix(),
		AuthEvents:  []string{"refresh_mint"},
	}

	additionalClaims := map[string]any{
		RefreshTokenUseField: RefreshTokenUseClaim,
		RefreshTargetField:   targetService,
		RefreshScopesField:   append([]string(nil), scopes...),
		RefreshOneTimeField:  true,
	}

	return s.TokenManager.GenerateTokenWithClaims(claims, additionalClaims)
}

// ValidateToken validates a token and returns its claims.
func (s *TokenService) ValidateToken(ctx context.Context, tokenString string) (*token.TSClaims, error) {
	claims, _, err := s.TokenManager.ParseToken(tokenString)
	if err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	return claims, nil
}

// UpdateGroupScopes updates the group-to-scope mapping.
func (s *TokenService) UpdateGroupScopes(groupScopes map[string][]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.GroupScopes = groupScopes
}

// GenerateServiceToken generates a service-to-service access token for RFC 8693 token exchange.
// Unlike MintServiceToken which is used internally, this creates a token from an already-authorized
// bootstrap token's server-side policy.
// See: RFC 8693 Section 2.2.1 (Access Token Response)
func (s *TokenService) GenerateServiceToken(subject, audience string, scopes []string, ttl time.Duration) (string, error) {
	result, err := s.generateServiceTokenResult(subject, audience, scopes, ttl)
	if err != nil {
		return "", err
	}
	return result.JWT, nil
}

// GenerateServiceIdentityToken issues an access token from mTLS service identity proof.
func (s *TokenService) GenerateServiceIdentityToken(subject, audience string, scopes []string, ttl time.Duration) (string, error) {
	return s.generateServiceTokenWithContext(subject, audience, scopes, ttl, "service_identity_mtls", "service_identity_session", "service-identity")
}

type mintedAccessToken struct {
	JWT string
	JTI string
}

var generateServiceTokenForOAuth = (*TokenService).generateServiceTokenResult

func (s *TokenService) generateServiceTokenResult(subject, audience string, scopes []string, ttl time.Duration) (mintedAccessToken, error) {
	now := time.Now()
	return s.generateServiceTokenResultUntil(subject, audience, scopes, now, now.Add(ttl))
}

func (s *TokenService) generateServiceTokenResultUntil(subject, audience string, scopes []string, issuedAt, expiresAt time.Time) (mintedAccessToken, error) {
	return s.generateServiceTokenAtResult(subject, audience, scopes, issuedAt, expiresAt, "bootstrap_exchange", "bootstrap_token_exchange", "bootstrap-exchange")
}

func (s *TokenService) generateServiceIdentityTokenUntil(subject, audience string, scopes []string, issuedAt, expiresAt time.Time) (string, error) {
	return s.generateServiceTokenAt(subject, audience, scopes, issuedAt, expiresAt, "service_identity_mtls", "service_identity_session", "service-identity")
}

func (s *TokenService) generateServiceTokenWithContext(subject, audience string, scopes []string, ttl time.Duration, authMethod, authEvent, sessionPrefix string) (string, error) {
	result, err := s.generateServiceTokenWithContextResult(subject, audience, scopes, ttl, authMethod, authEvent, sessionPrefix)
	if err != nil {
		return "", err
	}
	return result.JWT, nil
}

func (s *TokenService) generateServiceTokenWithContextResult(subject, audience string, scopes []string, ttl time.Duration, authMethod, authEvent, sessionPrefix string) (mintedAccessToken, error) {
	now := time.Now()
	return s.generateServiceTokenAtResult(subject, audience, scopes, now, now.Add(ttl), authMethod, authEvent, sessionPrefix)
}

func (s *TokenService) generateServiceTokenAt(subject, audience string, scopes []string, issuedAt, expiresAt time.Time, authMethod, authEvent, sessionPrefix string) (string, error) {
	result, err := s.generateServiceTokenAtResult(subject, audience, scopes, issuedAt, expiresAt, authMethod, authEvent, sessionPrefix)
	if err != nil {
		return "", err
	}
	return result.JWT, nil
}

func (s *TokenService) generateServiceTokenAtResult(subject, audience string, scopes []string, issuedAt, expiresAt time.Time, authMethod, authEvent, sessionPrefix string) (mintedAccessToken, error) {
	if subject == "" {
		return mintedAccessToken{}, errors.New("subject cannot be empty")
	}
	if audience == "" {
		return mintedAccessToken{}, errors.New("audience cannot be empty")
	}
	if !issuedAt.Before(expiresAt) {
		return mintedAccessToken{}, errors.New("ttl must be greater than zero")
	}
	jti, err := s.generateOpaqueToken(32)
	if err != nil {
		return mintedAccessToken{}, fmt.Errorf("generate access token ID: %w", err)
	}

	claims := &token.TSClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.Issuer,
			Subject:   subject,
			Audience:  []string{audience},
			ExpiresAt: jwt.NewNumericDate(expiresAt),
			NotBefore: jwt.NewNumericDate(issuedAt),
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ID:        jti,
		},
		ClusterID:   s.ClusterID,
		OpenCHAMIID: s.OpenCHAMIID,
		Scope:       append([]string(nil), scopes...), // Immutable server-determined scopes
		AuthLevel:   "IAL2",
		AuthFactors: 2,
		AuthMethods: []string{authMethod},
		SessionID:   fmt.Sprintf("%s-%s-%d", sessionPrefix, subject, issuedAt.UnixNano()),
		SessionExp:  expiresAt.Unix(),
		AuthEvents:  []string{authEvent},
	}

	jwtValue, err := s.TokenManager.GenerateToken(claims)
	if err != nil {
		return mintedAccessToken{}, err
	}
	return mintedAccessToken{JWT: jwtValue, JTI: jti}, nil
}

// GenerateRefreshToken generates a refresh token and creates a token family for replay detection.
// Per RFC 6749 Section 6, refresh tokens are used to obtain new access tokens without re-authentication.
// Per NIST SP 800-63-4 Section 6.2.3, we track token families for replay detection.
// See: RFC 6749 Section 6, NIST SP 800-63-4 Section 6.2.3
func (s *TokenService) GenerateRefreshToken(subject, audience string, scopes []string, maxTTL time.Duration) (string, string, error) {
	now := time.Now()
	return s.generateRefreshTokenUntil(subject, audience, scopes, now, now.Add(maxTTL))
}

func (s *TokenService) generateRefreshTokenUntil(subject, audience string, scopes []string, issuedAt, expiresAt time.Time) (string, string, error) {
	if subject == "" {
		return "", "", errors.New("subject cannot be empty")
	}
	if audience == "" {
		return "", "", errors.New("audience cannot be empty")
	}
	if !issuedAt.Before(expiresAt) {
		return "", "", errors.New("max_ttl must be greater than zero")
	}

	return s.generateRefreshTokenFamily(&RefreshTokenFamily{
		Subject:    subject,
		Audience:   audience,
		Scopes:     append([]string(nil), scopes...),
		IssuedAt:   issuedAt,
		ExpiresAt:  expiresAt,
		LastUsedAt: issuedAt,
	})
}

func (s *TokenService) generateServiceIdentityRefreshTokenUntil(policy *ServiceIdentityPolicy, issuedAt, expiresAt time.Time) (string, string, error) {
	binding, err := newServiceIdentityPolicyBinding(policy)
	if err != nil {
		return "", "", fmt.Errorf("build service identity refresh provenance: %w", err)
	}
	return s.generateRefreshTokenFamily(&RefreshTokenFamily{
		Subject:               policy.Subject,
		Audience:              policy.Audience,
		Scopes:                append([]string(nil), policy.Scopes...),
		IssuedAt:              issuedAt,
		ExpiresAt:             expiresAt,
		LastUsedAt:            issuedAt,
		ServiceIdentityPolicy: binding,
	})
}

func (s *TokenService) generateRefreshTokenFamily(family *RefreshTokenFamily) (string, string, error) {
	refreshToken, err := s.generateOpaqueToken(32)
	if err != nil {
		return "", "", fmt.Errorf("failed to generate refresh token: %w", err)
	}

	familyID, err := s.generateOpaqueToken(16)
	if err != nil {
		return "", "", fmt.Errorf("generate refresh token family ID: %w", err)
	}
	family.FamilyID = familyID
	family.CurrentTokenHash = HashBootstrapToken(refreshToken)
	if err := s.refreshTokenStore.SaveFamily(family); err != nil {
		return "", "", fmt.Errorf("failed to save refresh token family: %w", err)
	}

	return refreshToken, familyID, nil
}
