//go:build ignore

// SPDX-FileCopyrightText: 2026 OpenCHAMI a Series of LF Projects, LLC
// SPDX-License-Identifier: MIT

// Run from the TokenSmith module with go run tests/integration/review-gitlab-device-auth.go -help.
package main

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/golang-jwt/jwt/v5"
)

type policy struct {
	GitLab       string `json:"issuer"`
	Project      int64  `json:"project_id"`
	Issuer       string `json:"cluster_issuer"`
	Audience     string `json:"audience"`
	CacheSeconds int64  `json:"cache_seconds"`
	TokenSeconds int64  `json:"token_seconds"`
}

type reply struct {
	Transaction string `json:"transaction"`
	UserCode    string `json:"user_code"`
	URI         string `json:"verification_uri"`
	Interval    int64  `json:"interval"`
	Expires     int64  `json:"expires_in"`
	Access      string `json:"access_token"`
	Renewal     string `json:"renewal_token"`
	Deadline    int64  `json:"absolute_expires_at"`
	Error       string `json:"error"`
	Status      string `json:"status"`
}

type claims struct {
	jwt.RegisteredClaims
	Profile           string `json:"token_profile"`
	Class             string `json:"token_class"`
	Role              string `json:"role"`
	GitLab            string `json:"gitlab_issuer"`
	Project           int64  `json:"gitlab_project_id"`
	User              int64  `json:"gitlab_user_id"`
	Session           string `json:"session_id"`
	ApprovedAt        int64  `json:"approved_at"`
	SessionExpires    int64  `json:"session_exp"`
	MembershipChecked int64  `json:"membership_checked_at"`
}

func main() {
	config := flag.String("config", "", "path to the running broker's JSON configuration")
	broker := flag.String("broker", "", "HTTPS broker URL (defaults to device_auth.cluster_issuer)")
	role := flag.String("role", "", "expected result: admin, operator, viewer, or denied")
	user := flag.Int64("user", 0, "approving account's GitLab numeric user ID (required for an issued role)")
	demote := flag.String("demote-to", "", "expected reduced role after you edit membership in GitLab")
	flag.Parse()
	if err := review(*config, *broker, *role, *user, *demote, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
}

func review(config, broker, role string, user int64, demote string, input io.Reader) error {
	ranks := map[string]int{"viewer": 1, "operator": 2, "admin": 3}
	if (role != "denied" && (ranks[role] == 0 || user <= 0)) ||
		(demote != "" && (ranks[demote] == 0 || ranks[demote] >= ranks[role])) {
		return errors.New("supply -role and, for an issued role, -user; -demote-to must be a reduced role")
	}
	data, err := os.ReadFile(config)
	if err != nil {
		return errors.New("could not read -config")
	}
	var file struct {
		Policy policy `json:"device_auth"`
	}
	if json.Unmarshal(data, &file) != nil || file.Policy.Audience == "" ||
		file.Policy.Project <= 0 || file.Policy.CacheSeconds < 1 || file.Policy.TokenSeconds < 1 {
		return errors.New("expected a device_auth policy in -config")
	}
	p := file.Policy
	if broker == "" {
		broker = p.Issuer
	}
	base := strings.TrimRight(broker, "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" {
		return errors.New("broker must be an HTTPS origin")
	}
	client := &http.Client{
		Timeout:       65 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	post := func(route, body, bearer string, want int) (reply, error) {
		var result reply
		status, err := request(client, base+"/device-auth/"+route, body, bearer, &result)
		if err != nil {
			return reply{}, fmt.Errorf("%s: %w", route, err)
		}
		if status != want {
			return reply{}, fmt.Errorf("%s returned HTTP %d, expected %d", route, status, want)
		}
		if want >= 400 && (result.Error != "authorization_failed" || result.Access != "" || result.Renewal != "") {
			return reply{}, fmt.Errorf("%s did not return a credential-free denial", route)
		}
		return result, nil
	}
	if _, err := post("start", `{"role":"admin"}`, "", 400); err != nil {
		return err
	}
	started := time.Now()
	challenge, err := post("start", "{}", "", 200)
	if err != nil {
		return err
	}
	if challenge.URI != p.GitLab+"/oauth/device" || challenge.UserCode == "" ||
		challenge.Transaction == "" || challenge.Interval < 1 ||
		challenge.Interval > challenge.Expires || challenge.Expires > 300 {
		return errors.New("invalid GitLab approval challenge")
	}
	pollData, _ := json.Marshal(map[string]string{"transaction": challenge.Transaction})
	pollBody := string(pollData)
	interval := time.Duration(challenge.Interval) * time.Second
	time.Sleep(interval)
	pending, err := post("poll", pollBody, "", 200)
	if err != nil {
		return err
	}
	if pending.Error != "authorization_pending" || pending.Access != "" || pending.Renewal != "" {
		return errors.New("expected authorization_pending before browser approval")
	}
	fmt.Println("PASS: caller-selected role rejected and login pending before approval")
	reader := bufio.NewReader(input)
	fmt.Printf("Open %s in the intended GitLab account, enter %s, and approve.\n", challenge.URI, challenge.UserCode)
	fmt.Println("Press Enter after GitLab confirms approval.")
	if _, err := reader.ReadString('\n'); err != nil {
		return errors.New("browser approval was not confirmed")
	}
	var login reply
	deadline := started.Add(time.Duration(challenge.Expires) * time.Second)
	for time.Now().Add(interval).Before(deadline) {
		time.Sleep(interval)
		status, err := request(client, base+"/device-auth/poll", pollBody, "", &login)
		if err != nil {
			return fmt.Errorf("poll: %w", err)
		}
		if status == 401 && role == "denied" && time.Now().Before(deadline) &&
			login.Error == "authorization_failed" && login.Access == "" && login.Renewal == "" {
			fmt.Println("PASS: browser-approved login received HTTP 401 without credentials")
			return nil
		}
		if status != 200 {
			return fmt.Errorf("poll after browser approval returned HTTP %d (expected role %q)", status, role)
		}
		if login.Error == "slow_down" {
			interval += 5 * time.Second
		} else if login.Error != "authorization_pending" {
			break
		}
		if login.Access != "" || login.Renewal != "" {
			return errors.New("pending poll returned credentials")
		}
		login = reply{}
	}
	if login.Access == "" || login.Renewal == "" {
		return errors.New("approval did not yield a session before the device deadline")
	}
	if role == "denied" {
		return errors.New("a session was issued to an account expected to be denied")
	}
	key, err := signingKeys(client, base)
	if err != nil {
		return err
	}
	first, err := verify(login, p, key, role, user)
	if err != nil {
		return err
	}
	if _, err := post("poll", pollBody, "", 401); err != nil {
		return err
	}
	fmt.Printf("PASS: signed %s JWT verified against broker JWKS and transaction replay denied\n", role)
	if demote != "" {
		fmt.Printf("Reduce this account's effective project role in GitLab so TokenSmith should issue %s.\n", demote)
		fmt.Println("Press Enter after GitLab shows the new effective role.")
		if _, err := reader.ReadString('\n'); err != nil {
			return errors.New("GitLab membership change was not confirmed")
		}
		wait := p.CacheSeconds + 1
		fmt.Printf("Waiting %d seconds for the membership cache to expire.\n", wait)
		time.Sleep(time.Duration(wait) * time.Second)
		role = demote
	}
	renewed, err := post("renew", "{}", login.Renewal, 200)
	if err != nil {
		return err
	}
	next, err := verify(renewed, p, key, role, user)
	if err != nil {
		return err
	}
	if renewed.Renewal != "" || next.Session != first.Session || next.ID == first.ID ||
		next.ApprovedAt != first.ApprovedAt || next.SessionExpires != first.SessionExpires ||
		(demote != "" && next.MembershipChecked <= first.MembershipChecked) {
		return errors.New("renewal did not preserve the session and its deadline or recheck demoted membership")
	}
	fmt.Printf("PASS: renewal issued a new %s JWT with the original approval deadline\n", role)
	logout, err := post("logout", "{}", login.Renewal, 200)
	if err != nil {
		return err
	}
	if logout.Status != "logged_out" {
		return errors.New("missing logout confirmation")
	}
	if _, err := post("renew", "{}", login.Renewal, 401); err != nil {
		return err
	}
	fmt.Println("PASS: logout succeeded and the renewal handle was rejected")
	return nil
}

func request(client *http.Client, endpoint, body, bearer string, out any) (int, error) {
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequest(method, endpoint, bytes.NewBufferString(body))
	if err != nil {
		return 0, errors.New("could not construct request")
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("broker request failed; check connectivity and HTTPS trust")
	}
	defer resp.Body.Close()
	if method == http.MethodPost && resp.Header.Get("Cache-Control") != "no-store" {
		return 0, fmt.Errorf("HTTP %d response is missing Cache-Control: no-store", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || json.Unmarshal(payload, out) != nil {
		return 0, fmt.Errorf("HTTP %d response did not contain readable JSON", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

func signingKeys(client *http.Client, base string) (jwt.Keyfunc, error) {
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	status, err := request(client, base+"/.well-known/jwks.json", "", "", &jwks)
	if err != nil || status != 200 {
		return nil, errors.New("could not read broker JWKS")
	}
	return func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		for _, raw := range jwks.Keys {
			key, err := jwkset.NewJWKFromRawJSON(raw, jwkset.JWKMarshalOptions{}, jwkset.JWKValidateOptions{})
			if err != nil || kid == "" || key.Marshal().KID != kid {
				continue
			}
			if public, ok := key.Key().(*rsa.PublicKey); ok {
				return public, nil
			}
		}
		return nil, errors.New("token key missing from broker JWKS")
	}, nil
}

func verify(result reply, p policy, key jwt.Keyfunc, role string, user int64) (claims, error) {
	var c claims
	_, err := jwt.ParseWithClaims(result.Access, &c, key,
		jwt.WithValidMethods([]string{"PS256"}), jwt.WithIssuer(p.Issuer),
		jwt.WithAudience(p.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || c.IssuedAt == nil || c.ExpiresAt == nil {
		return claims{}, errors.New("JWT signature, issuer, audience, or timestamp validation failed")
	}
	if c.Profile != "human-session-v1" {
		return claims{}, errors.New("signed JWT did not declare the human-session-v1 profile")
	}
	if c.Role != role {
		return claims{}, fmt.Errorf("signed JWT did not contain the expected role %q", role)
	}
	if c.Class != "human" || c.GitLab != p.GitLab || c.Project != p.Project ||
		c.User != user || c.Subject != fmt.Sprintf("%s/user/%d", p.GitLab, user) ||
		c.Session == "" || c.ID == "" {
		return claims{}, errors.New("signed JWT did not match the expected GitLab identity, project, and session")
	}
	life := c.ExpiresAt.Unix() - c.IssuedAt.Unix()
	if life <= 0 || life > p.TokenSeconds || life != result.Expires ||
		c.SessionExpires-c.ApprovedAt != 36000 || c.SessionExpires != result.Deadline ||
		c.ExpiresAt.Unix() > c.SessionExpires {
		return claims{}, errors.New("JWT lifetime or ten-hour absolute approval deadline is incorrect")
	}
	return c, nil
}
