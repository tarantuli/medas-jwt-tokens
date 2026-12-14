<?php

declare(strict_types=1);

namespace Medas\JwtTokens;

use Firebase\JWT\{JWT, Key};
use Medas\Core\{
    Attributes\ConfigValue,
    Attributes\Service,
    Interfaces\AuthenticationData,
    Interfaces\AuthenticationTokenController,
    Interfaces\CacheManager
};
use Medas\Json\JsonEncoder;
use Medas\ObjectToArraySerializer\ObjectToArraySerializer;

/**
 * Signs and verifies JWTs.
 *
 * With an HMAC algorithm (HS256, the default), one shared secret both signs and verifies, so every application that
 * can verify a token can also make one. With an asymmetric algorithm (RS256, ES256…), the issuing application holds
 * the private key and the others only the public key: they accept tokens but can't make them. An application with
 * only a verification key gets CannotSignTokens from create().
 */
#[Service]
readonly class JwtAuthTokenController implements AuthenticationTokenController
{
    private const array ASYMMETRIC_PREFIXES = ['RS', 'PS', 'ES'];

    /**
     * A PEM key as is, or the contents of the PEM file the setting names (a multi-line key is awkward in .env)
     */
    private static function readKey(string $value): string
    {
        if ($value === '' || str_starts_with(ltrim($value), '-----BEGIN')) {
            return $value;
        }

        if (is_file($value) && is_readable($value)) {
            return (string) file_get_contents($value);
        }

        return $value;
    }

    public function __construct(
        private CacheManager                      $cacheManager,
        private JsonEncoder                       $jsonEncoder,
        private ObjectToArraySerializer           $serializer,

        #[ConfigValue(ConfigOptions\JwtAuthTokenLifetime::class)]
        private int                               $lifetime,

        #[ConfigValue(ConfigOptions\JwtAuthTokenKey::class)]
        private string                            $tokenKey,

        #[ConfigValue(ConfigOptions\JwtAuthTokenAlgorithm::class)]
        private string                            $algorithm,

        // Optional: an application that can take tokens back registers one.
        private Interfaces\RevocationChecker|null $revocationChecker = null,

        #[ConfigValue(ConfigOptions\JwtAuthTokenVerificationKey::class)]
        private string                            $verificationKey = '',
    )
    {
    }

    public function create(AuthenticationData $data): string
    {
        $signingKey = $this->signingKey();

        if ($signingKey === '') {
            throw new Exceptions\CannotSignTokens($this->algorithm);
        }

        $issuedAt = time();

        $payload = [
            'data' => $this->jsonEncoder->encode($this->serializer->serialize($data)),
            'class' => $data::class,

            // A token ends when it runs out: the JWT library refuses one past its
            // `exp` when decoding. Before that, only a RevocationChecker can end it,
            // by its `iat`.
            'iat' => $issuedAt,
            'exp' => $issuedAt + $this->lifetime,
        ];

        return JWT::encode($payload, $signingKey, $this->algorithm);
    }

    /**
     * The shared secret, or the private key
     */
    private function signingKey(): string
    {
        return $this->isAsymmetric() ? self::readKey($this->tokenKey) : $this->tokenKey;
    }

    public function invalidate(string $token): void
    {
        // Do nothing, JWT tokens cannot be invalidated.
    }

    public function data(string $token): AuthenticationData|null
    {
        try {
            $cache = $this->cacheManager->get('memory');
        }
        catch (\Exception) {
            return $this->decode($token);
        }

        return $cache->get('jwt-tokens:data:' . sha1($token), fn() => $this->decode($token));
    }

    private function decode(string $token): AuthenticationData|null
    {
        $key = $this->verificationKey();

        if ($key === '') {
            return null;
        }

        // The Key binds the algorithm, so a token whose header names another one (say HS256, signed with the public
        // key as the secret) is refused
        try {
            $payload = JWT::decode($token, new Key($key, $this->algorithm));
        }
        catch (\Throwable) {
            return null;
        }

        // A token without these claims was issued before tokens expired, and would
        // otherwise never run out.
        if (!isset($payload->iat, $payload->exp)) {
            return null;
        }

        // Check that the class name is an instance of AuthenticationData.
        /** @var string $class */
        $class = $payload->class;

        if (!is_a($class, AuthenticationData::class, true)) {
            return null;
        }

        $data = $this->jsonEncoder->decode($payload->data);

        if ($data === null) {
            return null;
        }

        /** @var AuthenticationData $authenticationData */
        $authenticationData = $this->serializer->unserialize($data, class: $class);

        if ($this->revocationChecker?->isRevoked($authenticationData, (int) $payload->iat)) {
            return null;
        }

        return $authenticationData;
    }

    /**
     * The shared secret, or the public key: the verification key if one is set, else (asymmetric) the public half of
     * the private key, so the issuing application doesn't need both
     */
    private function verificationKey(): string
    {
        if (!$this->isAsymmetric()) {
            return $this->verificationKey !== '' ? $this->verificationKey : $this->tokenKey;
        }

        if ($this->verificationKey !== '') {
            return self::readKey($this->verificationKey);
        }

        $privateKey = self::readKey($this->tokenKey);

        if ($privateKey === '') {
            return '';
        }

        $resource = openssl_pkey_get_private($privateKey);

        if ($resource === false) {
            return '';
        }

        return openssl_pkey_get_details($resource)['key'] ?? '';
    }

    private function isAsymmetric(): bool
    {
        return in_array(substr($this->algorithm, 0, 2), self::ASYMMETRIC_PREFIXES, true);
    }

    public function userId(string $token): mixed
    {
        return $this->data($token)?->getUserId();
    }
}
