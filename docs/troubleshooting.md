<!--
Copyright © 2026 OpenCHAMI a Series of LF Projects, LLC

SPDX-License-Identifier: MIT
-->

# TokenSmith troubleshooting guide

This guide addresses common issues and how to diagnose and resolve them.

For stable TokenSmith log fields, event names, failure categories, and redaction rules, see [TokenSmith logging contract](./logging-contract.md).

## Token exchange fails

### Symptom: "401 Unauthorized" when exchanging an OIDC token for a TokenSmith JWT

**Cause**: TokenSmith is not correctly configured or cannot reach the OIDC provider.

**Diagnosis**:

1. Verify OIDC provider is running:
   ```bash
   curl -s "https://your-oidc-issuer/.well-known/openid-configuration" | jq .
   ```
   If this fails, your OIDC provider is unreachable.

2. Check TokenSmith logs for OIDC discovery errors:
   ```
   level=error msg="oidc discovery failed" issuer="..." error="..."
   ```

3. Verify client credentials:
   ```bash
   echo "Configured issuer: $(echo $OIDC_ISSUER_URL)"
   echo "Configured client ID: $(echo $OIDC_CLIENT_ID)"
   # Secret is not echoed for safety
   ```

4. Test token validation with a known OIDC token:
    ```bash
    curl -X POST "http://localhost:8080/oauth/exchange" \
      -H "Authorization: Bearer $KEYCLOAK_TOKEN" \
      -H "Content-Type: application/json" \
      -d '{"target_service":"smd"}'
    ```

   If the error says the introspection endpoint is missing, inspect the
   discovery document for `token_introspection_endpoint` or
   `introspection_endpoint`. If neither is present, configure
   `--oidc-introspection-endpoint` or
   `TOKENSMITH_OIDC_INTROSPECTION_ENDPOINT` explicitly.

**Resolution**:

1. Ensure OIDC provider is reachable from TokenSmith:
   - Check firewall rules
   - Check network connectivity
   - Verify DNS resolution

2. Verify OIDC client credentials:
   - Compare `$OIDC_CLIENT_ID` with the OIDC provider configuration
   - Verify `$OIDC_CLIENT_SECRET` is correct (try rotating the secret in OIDC provider if unsure)

3. Check token validity:
    - Ensure the OIDC token is not expired
    - Verify the token includes the Keycloak fields described in [Keycloak token exchange](./keycloak-token-exchange.md)

---

## Service client lifecycle issues

Configure a writable absolute `TOKENSMITH_SERVICE_IDENTITY_POLICY_STORE` path
(`--service-identity-policy-store`), including native bootstrap-only deployments.
Downgrade compatibility for persisted stores is not promised; plan credential
reissuance or store migration before downgrading.

`GetToken` and `ForceRefresh` explicitly acquire or rotate even while the access
token is fresh. Use `RefreshTokenIfNeeded` for conditional renewal. Recovery
after terminal family expiry requires updated clients, valid HTTPS mTLS material,
and a dedicated service identity policy; bootstrap-only sessions still expire.

### Symptom: `refresh token expired` or `ErrRefreshTokenExpired`

**Cause**: The refresh family hit its absolute TTL and the client has no mTLS recovery path.

**Diagnosis**:

1. Inspect `client.Stats()`.
2. Check `HasRefreshToken` and `RefreshExpiresAt`.
3. If `RefreshExpiresAt` is in the past and no cert plus key are configured, bootstrap-only callers are at terminal expiry.
4. If the refresh family is already locally expired, or the server returned a complete, non-truncated `400 invalid_grant`, confirm the caller has valid mTLS cert and key material. Those are the only cases that trigger one replacement attempt.
5. If the failure was a timeout, transport error, or 5xx, treat it as transient. It does not switch the caller into mTLS recovery mode.
6. If `RefreshTokenIfNeeded` sees a fresh access token, it returns without changing state, even if a later refresh-family change is now visible.

**Resolution**:

1. If you expect recovery, configure both `TOKENSMITH_SERVICE_IDENTITY_CERT` and `TOKENSMITH_SERVICE_IDENTITY_KEY`, and point `TOKENSMITH_URL` at `https://...`.
2. If you are bootstrap-only, mint a new bootstrap token and initialize a new client session.
3. If you are using mTLS callers, create the dedicated service identity policy before upgrade and make sure `TOKENSMITH_SERVICE_IDENTITY_POLICY_STORE` points at the same store path the server reads.

### Symptom: mTLS replacement fails or never starts

**Cause**: The client has cert or key material missing, unreadable, or paired with a plaintext TokenSmith URL.

**Diagnosis**:

1. Verify both files exist and are readable.
2. Verify the URL scheme is HTTPS.
3. Check for `invalid service identity client certificate configuration` in the error chain.
4. Confirm the server response was `400 invalid_grant`, not a transient or 5xx failure.
5. Auto-refresh retries transient mTLS replacement failures on its next interval. A permanent failure such as a policy denial stops the loop while the family is expired. Fix the certificate or policy, then retry with a new lifecycle call.

**Resolution**:

1. Set both `TOKENSMITH_SERVICE_IDENTITY_CERT` and `TOKENSMITH_SERVICE_IDENTITY_KEY`.
2. Use an `https://` TokenSmith URL.
3. Retry the lifecycle call after correcting the material or URL. Restart only when the consuming service snapshots this configuration at startup.
4. If the service identity policy was replaced or revoked, mint a new session after the new state is visible.

### Symptom: replay errors look like expiry

**Cause**: A consumed bootstrap token was replayed, or an old rotated refresh token was reused.

**Diagnosis**:

1. `invalid_grant` with consumed bootstrap wording means bootstrap replay, not family expiry.
2. `refresh token expired` or `ErrRefreshTokenExpired` means the family deadline passed.
3. `refresh token hash mismatch` or family revocation means refresh replay, not terminal expiry.

**Resolution**:

1. Bootstrap replay needs a fresh bootstrap token and a new bootstrap exchange from the same bootstrap store path, because the consumed bootstrap token cannot be reused.
2. Refresh replay needs a new bootstrap exchange because the whole family is revoked.
3. `Initialize` only retries failures that are still safely pre-send. If the request may already have reached TokenSmith, treat the bootstrap credential as spent and mint a fresh one.

### Symptom: Stats are confusing

**Cause**: `RefreshExpiresAt` is the family deadline, not a renewed lease.

**Diagnosis**:

1. `LastRefresh` is the last attempt time.
2. `LastSuccess` is the last successful refresh or replacement.
3. `RefreshExpiresAt` stays fixed for the family and does not move forward on rotation.
4. `Stats()` reports operation-level lifecycle counters, not per-caller wait counts.

**Resolution**:

1. Use `RefreshExpiresAt` to decide whether terminal expiry is near.
2. Use `ExpiresAt` to judge whether the current access token still has time left.

### Symptom: mTLS caller fails after upgrade because policy is missing

**Cause**: The caller switched to the mTLS path before a dedicated service identity policy was created for its subject.

**Diagnosis**:

1. Run `tokensmith service-identity-policy list` against the store path.
2. Confirm the subject, audience, scopes, and TTL values match the caller you are upgrading.
3. Check that the service is reading the same `TOKENSMITH_SERVICE_IDENTITY_POLICY_STORE` path you used when creating the policy.

**Resolution**:

1. Create the dedicated policy before retrying the caller upgrade.
2. Do not rely on bootstrap tokens to authorize `POST /service-identity/session`.
3. There is no automatic migration from bootstrap-only callers to mTLS policies.

### Symptom: bootstrap provisioning fails or keeps replaying

**Cause**: The bootstrap token was minted against a different store path, or the same one-time token was reused.

**Diagnosis**:

1. Confirm `tokensmith bootstrap-token create` used the same `--bootstrap-store` path as the running service.
2. Check for `bootstrap token already consumed` in TokenSmith logs.

**Resolution**:

1. Mint a fresh bootstrap token from the same store path.
2. Do not reuse a consumed bootstrap token across services.

For the full caller-side behavior, see [Internal service auth](./internal-service-auth.md).

---

## Local user token generation fails

### Symptom: "user-token create" command fails with permission error or endpoint not found

**Cause 1**: `--enable-local-user-mint` was not set when TokenSmith started.

**Cause 2**: TokenSmith was started on a non-default port or from a remote machine.

**Diagnosis**:

1. Verify `--enable-local-user-mint` flag was used:
   ```bash
   ps aux | grep tokensmith
   # Look for "enable-local-user-mint" in the process command
   ```

2. Check if the local admin endpoint is responding:
   ```bash
   curl -i "http://localhost:8080/admin/oidc/config"
   ```
   - **200 OK**: Admin endpoint is accessible
   - **403 Forbidden**: Request is not from localhost (non-local access)
   - **404 Not Found**: TokenSmith is not running or admin endpoint is disabled

3. Verify port configuration:
   ```bash
   # Check which port TokenSmith is listening on
   netstat -tlnp | grep tokensmith
   # Or use the status command if available
   tokensmith server status
   ```

**Resolution**:

1. Restart TokenSmith with the flag:
   ```bash
   tokensmith serve --enable-local-user-mint \
     --issuer http://localhost:8080 \
     --oidc-issuer https://issuer.example
   ```

2. If running remote TokenSmith, tunnel through localhost:
   ```bash
   # On remote machine (via SSH)
   ssh -L 8080:localhost:8080 user@remote-tokensmith-host
   # Then run locally:
   tokensmith user-token create --subject "user" --scopes "admin"
   ```

3. If using non-standard port, configure CLI:
   ```bash
   export TOKENSMITH_ADMIN_URL="http://localhost:9090"
   tokensmith user-token create ...
   ```

---

## OIDC provider reconfiguration fails

### Symptom: "oidc configure" command fails with "already configured" or discovery error

**Cause 1**: Existing provider is configured and `--replace-existing` flag is missing.

**Cause 2**: New OIDC provider is unreachable or has invalid configuration.

**Diagnosis**:

1. Check current OIDC configuration:
   ```bash
   tokensmith oidc status
   # Shows: issuer, client ID, and whether local user minting is enabled
   ```

2. Attempt a dry-run to validate without applying:
   ```bash
   tokensmith oidc configure \
     --issuer-url "https://new-provider.example.com" \
     --client-id "new-client" \
     --dry-run
   # Should show: "would create" or "would replace"
   # If it fails here, new provider is invalid
   ```

3. Manually test new provider discovery:
   ```bash
   curl -s "https://new-provider.example.com/.well-known/openid-configuration" | jq .
   ```

**Resolution**:

1. If replacing an existing provider, pass the flag:
   ```bash
   tokensmith oidc configure \
     --issuer-url "https://new-provider.example.com" \
     --client-id "new-client" \
     --replace-existing
   ```

2. Verify new provider is reachable:
   - Check firewall rules
   - Check DNS resolution
   - Verify provider URL is correct (no typos)

3. Provide client secret at runtime:
   ```bash
   export OIDC_CLIENT_SECRET="new-secret"
   tokensmith oidc configure \
     --issuer-url "https://new-provider.example.com" \
     --client-id "new-client" \
     --replace-existing
   ```

---

## TokenSmith JWT verification fails

### Symptom: Client receives valid TokenSmith JWT but services reject it with "invalid signature" or "invalid claims"

**Cause**: Service is using wrong signing key or outdated key.

**Diagnosis**:

1. Check TokenSmith signing key rotation:
   ```bash
   # Review TokenSmith logs for key rotation events
   journalctl -u tokensmith -g "key rotation\|signing key"
   ```

2. Verify service validation config:
   - Is the service using JWKS endpoint? Check if it's refreshing keys.
   - Is the service using static public keys? They may have become stale.

3. Extract and inspect the token:
   ```bash
   # Decode (not verify) the token to see claims
   echo "<JWT_TOKEN>" | cut -d. -f2 | base64 -d | jq .
   ```

4. Check signing algorithm:
   ```bash
   # Extract header
   echo "<JWT_TOKEN>" | cut -d. -f1 | base64 -d | jq .
   # Should show "alg": "ES256" or similar
   ```

**Resolution**:

1. Ensure service is refreshing JWKS keys:
   - If using tokensmith pkg/authn middleware: automatic
   - If custom validation: implement periodic JWKS refresh

2. If using static keys, rotate and redeploy services.

3. Verify token was signed with correct key:
   - Use the `/jwks` endpoint to get the current key: `curl http://localhost:8080/jwks`
   - Match the `kid` (key ID) in token header with active key

---

## Claims are missing or incorrect

### Symptom: TokenSmith JWT is missing expected claims or claims have wrong values

**Cause**: OIDC provider not returning required claims or TokenSmith not mapping them correctly.

**Diagnosis**:

1. Decode the incoming OIDC token (before exchange):
   ```bash
   # If you have a raw OIDC token from your provider:
   echo "<OIDC_TOKEN>" | cut -d. -f2 | base64 -d | jq .
   ```

2. Decode the resulting TokenSmith JWT:
   ```bash
   echo "<TOKENSMITH_JWT>" | cut -d. -f2 | base64 -d | jq .
   ```

3. Check the mapping contract:
   - See [Claim Reference](./claim-reference.md) for which claims TokenSmith includes
   - Verify OIDC provider includes required user claims

**Resolution**:

1. Ensure OIDC provider includes the claims:
   - Check OIDC provider client scopes (e.g., `email`, `profile`)
   - Verify user is in correct groups (if groups claims are expected)

2. Restart services consuming the token to clear caches.

3. Review custom claim mappers in your service (if applicable).

---

## Remote access to admin endpoints fails

### Symptom: "Forbidden" when calling `oidc configure` from a remote machine

**Cause**: Admin endpoints are local-only (by design). They only accept requests from `127.0.0.1` or `::1`.

**Diagnosis**:

```bash
# Verify endpoint is rejecting non-local requests
curl -v "http://remote-tokensmith:8080/admin/oidc/config"
# Should return: 403 Forbidden
```

**Resolution**:

1. **If TokenSmith is on a remote machine**, use SSH tunneling:
   ```bash
   ssh -L 8080:localhost:8080 user@remote-tokensmith
   # Then locally:
   tokensmith oidc configure ...
   ```

2. **If TokenSmith is in a container or cluster**, exec into the pod:
   ```bash
   # Kubernetes example
   kubectl exec -it deployment/tokensmith -- \
     tokensmith oidc configure \
       --issuer-url "https://..." \
       --client-id "..." \
       --replace-existing
   ```

3. **AVOID**: Do not expose admin endpoints publicly. Loopback-only access is a security boundary.

---

## Logs not showing enough detail

### Symptom: TokenSmith logs don't show enough information to diagnose an issue

**Diagnosis**:

Check log level:
```bash
echo $LOG_LEVEL
# Should be: debug, info, warn, error
```

**Resolution**:

1. Enable debug logging:
   ```bash
   export LOG_LEVEL="debug"
   export TOKENSMITH_ISSUER="http://localhost:8080"
   export TOKENSMITH_OIDC_PROVIDER="https://issuer.example"
   tokensmith serve
   ```

2. Search logs for specific errors:
   ```bash
   # On systemd:
   journalctl -u tokensmith -p err

   # Docker:
   docker logs <container> | grep -i error

   # Kubernetes:
   kubectl logs deployment/tokensmith | grep -i error
   ```

3. Collect logs before/after a failing operation:
   ```bash
   # Clear logs
   journalctl -u tokensmith --vacuum-time=1m
   # Perform operation
   # Collect logs
   journalctl -u tokensmith -n 100 --no-pager > tokensmith-logs.txt
   ```

---

## Performance issues

### Symptom: Token exchange or validation is slow

**Cause 1**: OIDC provider discovery or token validation is slow.

**Cause 2**: JWKS endpoint is not caching.

**Diagnosis**:

1. Measure OIDC provider latency:
   ```bash
   time curl -s "https://your-oidc-issuer/.well-known/openid-configuration" > /dev/null
   ```

2. Check JWKS cache hit rate:
   ```bash
   # Review logs for "jwks_cache" entries
   journalctl -u tokensmith | grep jwks_cache
   ```

3. Profile token exchange:
   ```bash
   # Measure individual request latency with curl
   time curl -X POST "http://localhost:8080/token" \
     -H "Content-Type: application/x-www-form-urlencoded" \
     -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=<TOKEN>&subject_token_type=urn:ietf:params:oauth:token-type:id_token" \
     -w "\nTotal time: %{time_total}s\n" -o /dev/null
   ```

**Resolution**:

1. **Slow OIDC provider**: Reduce latency by moving provider closer or improving network connectivity.

2. **JWKS cache misses**: Verify JWKS endpoint is responding with correct cache headers.

3. **Add caching layer**: Use HTTP caching proxy between TokenSmith and OIDC provider (only if safe for your use case).

---

## Related documentation

- [Token Flows](./token-flows.md) — Understanding upstream vs local token flows
- [Claim Reference](./claim-reference.md) — Available claims in TokenSmith JWTs
- [CLI Reference](./cli-reference.md) — Command-line interface reference
- [Environment Reference](./env-reference.md) — Environment variable reference
- [Security Notes](./security-notes.md) — Security considerations
