# Changelog

## Unreleased

- Removed the legacy `allowPrivateNetwork` option. Preflights containing `Access-Control-Request-Private-Network` now always return 403. The field remains in `Vary` for preflight responses.

## v4.0.0

- Require Componenta HTTP 2 and use its public `Componenta\Http\Origin` type and method validation. Replace imports of the removed `Componenta\Http\Middleware\Cors\Origin` class.
- Apply the configured method allowlist to actual responses and preflights.
- Validate the optional preflight header list when present and remove body framing fields from the successful 204.
- Preserve the first occurrence and spelling of normalized policy tokens while building lookup indexes.

## v3.0.0

### Security
- Opaque `null` origins can no longer be allowlisted, preventing unrelated sandboxed or privacy-sensitive contexts from sharing one trusted CORS identity.
- Subdomain wildcard origin patterns are rejected in every mode; private CORS policies now require exact origins, eliminating wildcard-subdomain takeover risk.

### Compatibility
- This is a breaking configuration change: deployments using entries such as `https://*.example.com` must replace them with explicit trusted origins before upgrading.
- The full `*` wildcard remains available only for deliberately public, non-credentialed resources.

### Architecture
- `allowPrivateNetwork` is documented as legacy PNA-preflight compatibility. Current Local Network Access uses a browser permission model and must not be treated as a CORS authorization boundary.

### Verification
- PHP 8.4 and 8.5, lowest and highest dependency sets.
- Composer strict validation and security audit.
- PHPStan level max over source and tests.
- Strict PHPUnit protocol/security regression suite.
- Infection mutation testing.

## v2.0.1

Standards-correctness patch release.

### Fixed
- HTTP and CORS method matching is now case-sensitive as required by RFC 9110.
- Configured custom methods preserve their exact spelling.
- Lowercase `options` is no longer treated as the standard `OPTIONS` CORS preflight method.
- Credentialed wildcard method responses preserve the exact requested method token.

### Verification
- PHP 8.4 and 8.5, lowest and highest dependency sets.
- Composer strict validation and security audit.
- PHPStan level max over source and tests.
- Strict PHPUnit configuration.
- Infection mutation coverage 100%, covered-code MSI 86%.

## v2.0.0

Breaking security-focused release.

### Security
- CORS is default-deny: an empty configuration no longer allows arbitrary origins.
- Credentialed CORS requires exact non-opaque HTTP(S) origins; `*`, `null`, and subdomain wildcards are rejected.
- Downstream CORS response headers are stripped and rebuilt from the central policy.
- Serialized origins are parsed strictly; URL paths, query strings, fragments, userinfo, malformed hosts, and port 0 are rejected.
- Preflight method/header names are validated as HTTP tokens.
- `Authorization` is handled explicitly when request-header wildcard configuration is used.
- Private Network Access requires explicit origins and participates in `Vary`.
- Rejected preflights are returned with `Cache-Control: no-store`.

### Compatibility
- Requires `psr/http-factory ^1.1`.
- Test implementation floor is `nyholm/psr7 ^1.8.2` for PHP 8.4 compatibility.
- Applications upgrading from v1 must explicitly configure `allowedOrigins`.

### Verification
- PHP 8.4 and 8.5, lowest and highest dependency sets.
- Composer strict validation and security audit.
- PHPStan level max over source and tests.
- Strict PHPUnit configuration.
- Infection mutation coverage 100%, covered-code MSI 85%.
