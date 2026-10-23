<?php

declare(strict_types=1);

namespace Medas\JwtTokensTest\Functional;

use Firebase\JWT\JWT;
use Medas\Core\Interfaces\{AuthenticationData, CacheManager, Uuid, UuidProvider};
use Medas\Json\JsonEncoder;
use Medas\JwtTokens\{
    Exceptions\CannotSignTokens,
    Interfaces\RevocationChecker,
    JwtAuthTokenController
};
use Medas\JwtTokensTest\MockUps\{AuthenticationDataMockUp, TestKeys};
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

    public function testAPublicKeyVerifiesTokensOfItsPrivateKey(): void
    {
        [$privateKey, $publicKey] = $this->keyPair();
        $issuer = $this->getTokenController(key: $privateKey, algorithm: 'RS256');

        $verifier = $this->getTokenController(
            key: '',
            algorithm: 'RS256',
            verificationKey: $publicKey
        );

        $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());

        self::assertSame(
            (string) $data->getUserId(),
            (string) $verifier->userId($issuer->create($data))
        );
    }

    public function testTheIssuerVerifiesItsOwnTokensWithoutAPublicKey(): void
    {
        [$privateKey] = $this->keyPair();
        $issuer = $this->getTokenController(key: $privateKey, algorithm: 'RS256');
        $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());

        self::assertSame(
            (string) $data->getUserId(),
            (string) $issuer->userId($issuer->create($data))
        );
    }

    public function testAVerifierCantIssueTokens(): void
    {
        [, $publicKey] = $this->keyPair();

        $verifier = $this->getTokenController(
            key: '',
            algorithm: 'RS256',
            verificationKey: $publicKey
        );

        $this->expectException(CannotSignTokens::class);

        $verifier->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));
    }

    public function testATokenOfAnotherPrivateKeyGivesNoData(): void
    {
        [$privateKey] = $this->keyPair();
        [, $otherPublicKey] = $this->keyPair('B');
        $issuer = $this->getTokenController(key: $privateKey, algorithm: 'RS256');

        $verifier = $this->getTokenController(
            key: '',
            algorithm: 'RS256',
            verificationKey: $otherPublicKey
        );

        $token = $issuer->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));

        self::assertNull($verifier->data($token));
    }

    // The classic algorithm confusion: an HS256 token signed with the public key as the secret, which anyone can make
    public function testAnHmacTokenSignedWithThePublicKeyGivesNoData(): void
    {
        [, $publicKey] = $this->keyPair();
        $forger = $this->getTokenController(key: $publicKey, algorithm: 'HS256');

        $verifier = $this->getTokenController(
            key: '',
            algorithm: 'RS256',
            verificationKey: $publicKey
        );

        $token = $forger->create(new AuthenticationDataMockUp(service(UuidProvider::class)->create()));

        self::assertNull($verifier->data($token));
    }

    public function testAKeyCanBeReadFromAFile(): void
    {
        [$privateKey, $publicKey] = $this->keyPair();
        $file = tempnam(sys_get_temp_dir(), 'jwt');

        file_put_contents($file, $publicKey);

        try {
            $issuer = $this->getTokenController(key: $privateKey, algorithm: 'RS256');

            $verifier = $this->getTokenController(
                key: '',
                algorithm: 'RS256',
                verificationKey: $file
            );

            $data = new AuthenticationDataMockUp(service(UuidProvider::class)->create());

            self::assertSame(
                (string) $data->getUserId(),
                (string) $verifier->userId($issuer->create($data))
            );
        }

        finally {
            unlink($file);
        }
    }

    /**
     * @return array{0: string, 1: string} a private and a public key, PEM: pair A, or B for a second, unrelated one
     */
    private function keyPair(string $which = 'A'): array
    {
        return $which === 'A'
            ? [TestKeys::A_PRIVATE, TestKeys::A_PUBLIC]
            : [TestKeys::B_PRIVATE, TestKeys::B_PUBLIC];
    }

    // Built by hand, not through the service manager: that hands out one shared
    // controller, so a second test could not get one with another lifetime.
    private function getTokenController(
        int                    $lifetime = 3600,
        string|null            $key = null,
        RevocationChecker|null $revocationChecker = null,
        string                 $algorithm = 'HS256',
        string                 $verificationKey = '',
    ): JwtAuthTokenController
    {
        return new JwtAuthTokenController(
            tokenKey: $key ?? random_bytes(32),
            algorithm: $algorithm,
            lifetime: $lifetime,
            serializer: service(ObjectToArraySerializer::class),
            cacheManager: service(CacheManager::class),
            jsonEncoder: service(JsonEncoder::class),
            revocationChecker: $revocationChecker,
            verificationKey: $verificationKey,
        );
    }
}
