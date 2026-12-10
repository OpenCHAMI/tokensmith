// Copyright © 2025 OpenCHAMI a Series of LF Projects, LLC
//
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/openchami/tokensmith/pkg/keys"
	tokenservice "github.com/openchami/tokensmith/pkg/tokenservice"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() (retErr error) {
	// Create key manager
	keyManager := keys.NewKeyManager()
	err := keyManager.GenerateRSAKeyPair()
	if err != nil {
		return fmt.Errorf("generate RSA key: %w", err)
	}

	// Configure token service
	config := tokenservice.Config{
		OIDCIssuerURL: "http://hydra:4445", // Hydra admin API URL
		Issuer:        "https://openchami.example.com",
		GroupScopes: map[string][]string{
			"admin":    {"admin", "write", "read"},
			"operator": {"write", "read"},
			"viewer":   {"read"},
			"user":     {"read"},
		},
		ClusterID:   "test-cluster-id",
		OpenCHAMIID: "test-openchami-id",
	}

	// Create token service
	tokenService, err := tokenservice.NewTokenService(keyManager, config)
	if err != nil {
		return fmt.Errorf("create token service: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, tokenService.Close()) }()

	// Create router
	r := chi.NewRouter()

	// Middleware
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)

	// Routes
	r.Route("/.well-known", func(r chi.Router) {
		r.Get("/jwks.json", tokenService.JWKSHandler)
	})

	r.Route("/oauth", func(r chi.Router) {
		r.Post("/token", tokenService.TokenExchangeHandler)
	})

	// Start server
	log.Println("Starting server on :8080")
	return http.ListenAndServe(":8080", r)
}
