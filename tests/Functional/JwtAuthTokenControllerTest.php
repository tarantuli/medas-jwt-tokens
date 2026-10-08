<?php

declare(strict_types=1);

namespace Medas\JwtTokensTest\Functional;

use Medas\Core\Interfaces\{CacheManager, Uuid, UuidProvider};
use Medas\Json\JsonEncoder;
use Medas\JwtTokens\JwtAuthTokenController;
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

    // Built by hand, not through the service manager: that hands out one shared
    // controller, so a second test could not get one with another lifetime.
    private function getTokenController(int $lifetime = 3600): JwtAuthTokenController
    {
        return new JwtAuthTokenController(
            tokenKey: random_bytes(32),
            algorithm: 'HS256',
            lifetime: $lifetime,
            serializer: service(ObjectToArraySerializer::class),
            cacheManager: service(CacheManager::class),
            jsonEncoder: service(JsonEncoder::class),
        );
    }
}
