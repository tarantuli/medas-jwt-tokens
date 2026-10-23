# medas-jwt-tokens

Part of the [Medas framework](https://github.com/tarantuli/medas-core).

## Description

A JWT-based implementation of `AuthenticationTokenController` using `firebase/php-jwt`. Tokens are signed with a configurable secret key and algorithm (default `HS256`). The `AuthenticationData` payload is serialized to an array via `medas-object-to-array-serializer`, JSON-encoded with `medas-json`'s binary-safe encoder, and embedded in the JWT claims alongside the class name. Decoding reverses the process — the class is reconstructed via `ObjectToArraySerializer::unserialize()`.

Decoded token payloads are cached in the memory cache (keyed by SHA1 of the token string), so repeated calls to `data()` within a single request only decode the JWT once.

Every token carries an `iat` and an `exp` claim; `data()` and `userId()` return `null` for a token past its `exp`, and for a token without these claims (issued before they existed).

**Revoking tokens.** `invalidate()` is a no-op: a JWT holds everything needed to accept it. An application that needs to take tokens back registers a `Medas\JwtTokens\Interfaces\RevocationChecker`. `JwtAuthTokenController` asks it about every token that is otherwise valid, passing the decoded data and the token's `iat`; a token it reports as revoked gives `null`. A typical checker keeps a moment per user before which that user's tokens no longer count. Without a registered checker, a token counts until its `exp`. For individually revocable tokens, see `medas-api-keys`'s `NamedTokenManager`.

Decoded results are cached per token in the memory cache, revocation included, so a token revoked during a request may still be accepted within that same process.

## Configuration options

| Option                                               | Default        | Description                                                                 |
|------------------------------------------------------|----------------|-----------------------------------------------------------------------------|
| `jwt-tokens.authentication-token-key`                | empty          | Signs tokens: the shared secret (HMAC), or the private key (asymmetric)     |
| `jwt-tokens.authentication-token-verification-key`   | empty          | Asymmetric only: the public key, for an application that only verifies      |
| `jwt-tokens.authentication-token-algorithm`          | `HS256`        | JWT signing algorithm (e.g. `HS256`, `RS256`, `ES256`)                      |
| `jwt-tokens.authentication-token-lifetime`           | `54000` (15 h) | Seconds a token stays valid after it is issued                              |

**Keys.** With an HMAC algorithm (`HS256`, the default), `authentication-token-key` is a shared secret that both signs
and verifies, as before. With an asymmetric algorithm (`RS256`, `PS256`, `ES256`…), it is the private key, and only the
application that issues tokens has it. Applications that only accept tokens set `authentication-token-verification-key`
to the public key and leave `authentication-token-key` empty: they can verify tokens but not make them (`create()` throws
`CannotSignTokens`). The issuing application needs no verification key; the public half of its private key is used.
For asymmetric algorithms, both settings take the PEM itself or the path to a PEM file. The verifying side always uses
the configured algorithm, so a token whose header names another one (e.g. HS256 signed with the public key) is refused.

```
# Issuer
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-private.pem
openssl pkey -in jwt-private.pem -pubout -out jwt-public.pem
```

## Usage

### Package developer context

Register the package and configure `JwtAuthTokenController` as the `AuthenticationTokenController` implementation:

```php
use Medas\JwtTokens\JwtTokensPackage;

JwtTokensPackage::instance();
```

Since `JwtAuthTokenController` implements `AuthenticationTokenController`, it is resolved automatically by the DI container whenever that interface is injected — no manual binding needed.

**Configuration:**

```yaml
jwt-tokens:
  authentication-token-key: $env(JWT_SECRET_KEY)
  authentication-token-algorithm: HS256
  authentication-token-lifetime: 54000
```

```
JWT_SECRET_KEY=your-long-random-secret-here
```

**Creating a token:**

```php
use Medas\Core\Interfaces\AuthenticationTokenController;
use Medas\Users\RestControllers\Logins\AuthenticationData;

$data = new AuthenticationData(userId: $user->id());
$token = $tokenController->create($data);
// Returns a signed JWT string
```

**Decoding a token:**

```php
$data = $tokenController->data($token);
// Returns the AuthenticationData object, or null if invalid/expired
```

**Adding custom claims** — populate `AuthenticationData::$additionalData` before creating the token; it is serialized into the JWT payload and available after decoding:

```php
$data = new AuthenticationData($user->id());
$data->additionalData['roles'] = ['admin', 'editor'];

$token = $tokenController->create($data);

// On a later request:
$decoded = $tokenController->data($token);
$roles = $decoded->additionalData['roles'];
```

### Backend user context

**Token expiry** — `JwtAuthTokenController` does not add an `exp` claim by default. If you need expiry, add it to `additionalData` and verify it manually in an `#[EventListener]` on `AuthorizationVote`, or subclass `JwtAuthTokenController`.

**Key rotation** — changing `jwt-tokens.key` invalidates all existing tokens immediately (they will fail verification). Plan rotation carefully or implement a transition period by accepting both the old and new key.

**No revocation** — once issued, a JWT is valid until it expires (or forever, if no expiry is set). For sessions that must be revocable (e.g., logout), use `medas-api-keys`'s `NamedTokenManager` instead.
