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

#[Service]
readonly class JwtAuthTokenController implements AuthenticationTokenController
{
    public function __construct(
        #[ConfigValue(ConfigOptions\JwtAuthTokenKey::class)]
        private string                            $tokenKey,

        #[ConfigValue(ConfigOptions\JwtAuthTokenAlgorithm::class)]
        private string                            $algorithm,

        #[ConfigValue(ConfigOptions\JwtAuthTokenLifetime::class)]
        private int                               $lifetime,
        private ObjectToArraySerializer           $serializer,
        private CacheManager                      $cacheManager,
        private JsonEncoder                       $jsonEncoder,

        // Optional: an application that can take tokens back registers one.
        private Interfaces\RevocationChecker|null $revocationChecker = null,
    )
    {
    }

    public function create(AuthenticationData $data): string
    {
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

        return JWT::encode($payload, $this->tokenKey, $this->algorithm);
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
        try {
            $payload = JWT::decode($token, new Key($this->tokenKey, $this->algorithm));
        }
        catch (\Exception) {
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

    public function userId(string $token): mixed
    {
        return $this->data($token)?->getUserId();
    }
}
