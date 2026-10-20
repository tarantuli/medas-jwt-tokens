<?php

declare(strict_types=1);

namespace Medas\JwtTokensTest\Functional;

use Firebase\JWT\JWT;
use Medas\Core\Interfaces\{AuthenticationData, CacheManager, Uuid, UuidProvider};
use Medas\Json\JsonEncoder;
use Medas\JwtTokens\{Interfaces\RevocationChecker, JwtAuthTokenController};
use Medas\JwtTokensTest\MockUps\AuthenticationDataMockUp;
use Medas\ObjectToArraySerializer\ObjectToArraySerializer;
use PHPUnit\Framework\TestCase;

class JwtAuthTokenControllerTest extends TestCase
{
    public function testBasicCreation(): void
    {
        $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());
        $controller = $this->getTokenController();
        $token = $controller->create($data);

        self::assertIsString($token);

        $result = $controller->data($token);

        self::assertEquals((string) $result->getUserId(), (string) $data->getUserId());
        self::assertInstanceOf(Uuid::class, $controller->userId($token));
    }

    public function testATokenCarriesWhenItWasIssuedAndWhenItExpires(): void
    {
        $token = $this->getTokenController(lifetime: 600)

            ->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));

        // The claims sit in the middle part of the token, readable without the key.
        $claims = json_decode(base64_decode(strtr(explode('.', $token)[1], '-_', '+/')), true);

        self::assertEqualsWithDelta(time(), $claims['iat'], 5);
        self::assertSame($claims['iat'] + 600, $claims['exp']);
    }

    public function testAnExpiredTokenGivesNoData(): void
    {
        // A lifetime in the past issues a token that has already run out.
        $controller = $this->getTokenController(lifetime: -60);
        $token = $controller->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));

        self::assertNull($controller->data($token));
        self::assertNull($controller->userId($token));
    }

    // Issued before tokens expired: no `iat` or `exp`, which would make it valid for
    // good.
    public function testATokenWithoutExpiryGivesNoData(): void
    {
        $key = random_bytes(32);
        $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());

        $token = JWT::encode([
            'data'
                => service(JsonEncoder::class)->encode(service(ObjectToArraySerializer::class)->serialize($data)),
            'class' => $data::class,
        ], $key, 'HS256');

        self::assertNull($this->getTokenController(key: $key)->data($token));
    }

    public function testARevokedTokenGivesNoData(): void
    {
        $checker = new class implements RevocationChecker
        {
            public int|null $issuedAt = null;

            public function isRevoked(AuthenticationData $data, int $issuedAt): bool
            {
                $this->issuedAt = $issuedAt;

                return true;
            }
        };

        $controller = $this->getTokenController(revocationChecker: $checker);
        $token = $controller->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));

        self::assertNull($controller->data($token));
        self::assertEqualsWithDelta(time(), $checker->issuedAt, 5);
    }

    public function testATokenTheCheckerKeepsGivesData(): void
    {
        $checker = new class implements RevocationChecker
        {
            public function isRevoked(AuthenticationData $data, int $issuedAt): bool
            {
                return false;
            }
        };

        $controller = $this->getTokenController(revocationChecker: $checker);
        $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());

        self::assertSame(
            (string) $data->getUserId(),
            (string) $controller->userId($controller->create($data))
        );
    }

    // Built by hand, not through the service manager: that hands out one shared
    // controller, so a second test could not get one with another lifetime.
    private function getTokenController(
        int                    $lifetime = 3600,
        string|null            $key = null,
        RevocationChecker|null $revocationChecker = null,
    ): JwtAuthTokenController
    {
        return new JwtAuthTokenController(
            tokenKey: $key ?? random_bytes(32),
            algorithm: 'HS256',
            lifetime: $lifetime,
            serializer: service(ObjectToArraySerializer::class),
            cacheManager: service(CacheManager::class),
            jsonEncoder: service(JsonEncoder::class),
            revocationChecker: $revocationChecker,
        );
    }
}
