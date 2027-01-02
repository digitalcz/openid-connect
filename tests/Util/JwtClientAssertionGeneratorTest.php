<?php

declare(strict_types=1);

namespace DigitalCz\OpenIDConnect\Util;

use DigitalCz\OpenIDConnect\TestCase;
use Jose\Component\Core\AlgorithmManager;
use Jose\Component\KeyManagement\JWKFactory;
use Jose\Component\Signature\Algorithm\Ed25519;
use Jose\Component\Signature\JWSVerifier;
use Jose\Component\Signature\Serializer\CompactSerializer;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;

#[CoversClass(JwtClientAssertionGenerator::class)]
class JwtClientAssertionGeneratorTest extends TestCase
{
    private const CLIENT_ID = 'test-client-id';
    private const AUDIENCE = 'https://example.com/token';
    private const CLIENT_SECRET = 'test-client-secret-that-is-long-enough-for-hmac-algorithms-minimum-256-bits';

    private JwtClientAssertionGenerator $generator;

    public function testGenerateWithSecret(): void
    {
        $jwk = (new JWKFactory())->fromSecret(self::CLIENT_SECRET);
        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'HS256', 300);

        $this->assertIsString($jwt);
        $this->assertStringContainsString('.', $jwt);

        // Parse JWT to verify structure
        $parsed = JWT::parse($jwt);
        $this->assertArrayHasKey('header', $parsed);
        $this->assertArrayHasKey('payload', $parsed);
        $this->assertArrayHasKey('signature', $parsed);

        // Verify header
        $header = $parsed['header'];
        $this->assertSame('HS256', $header['alg']);
        $this->assertSame('JWT', $header['typ']);

        // Verify payload
        $payload = $parsed['payload'];
        $this->assertSame(self::CLIENT_ID, $payload['iss']);
        $this->assertSame(self::CLIENT_ID, $payload['sub']);
        $this->assertSame(self::AUDIENCE, $payload['aud']);
        $this->assertArrayHasKey('jti', $payload);
        $this->assertArrayHasKey('iat', $payload);
        $this->assertArrayHasKey('exp', $payload);
        $this->assertIsString($payload['jti']);
        $this->assertIsInt($payload['iat']);
        $this->assertIsInt($payload['exp']);
        $this->assertGreaterThan($payload['iat'], $payload['exp']);
    }

    public function testGenerateWithPrivateKey(): void
    {
        $privateKey = $this->generateRsaPrivateKey();
        $jwk = (new JWKFactory())->fromKey($privateKey);

        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'RS256', 300);

        $this->assertIsString($jwt);

        // Parse JWT to verify structure
        $parsed = JWT::parse($jwt);
        $header = $parsed['header'];
        $payload = $parsed['payload'];

        // Verify header
        $this->assertSame('RS256', $header['alg']);
        $this->assertSame('JWT', $header['typ']);

        // Verify payload
        $this->assertSame(self::CLIENT_ID, $payload['iss']);
        $this->assertSame(self::CLIENT_ID, $payload['sub']);
        $this->assertSame(self::AUDIENCE, $payload['aud']);
        $this->assertArrayHasKey('jti', $payload);
        $this->assertArrayHasKey('iat', $payload);
        $this->assertArrayHasKey('exp', $payload);
    }

    public function testGenerateWithJwk(): void
    {
        $privateKey = $this->generateRsaPrivateKey();
        $jwk = (new JWKFactory())->fromKey($privateKey);

        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'RS256', 300);

        $this->assertIsString($jwt);

        // Parse JWT to verify structure
        $parsed = JWT::parse($jwt);
        $this->assertArrayHasKey('header', $parsed);
        $this->assertArrayHasKey('payload', $parsed);
    }

    public function testEd25519AssertionIsVerifiableOnlyWithMatchingPublicKey(): void
    {
        $jwkFactory = new JWKFactory();
        $jwk = $jwkFactory->okp('Ed25519');

        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'Ed25519', 300);

        $this->assertSame('Ed25519', JWT::parse($jwt)['header']['alg']);

        $jws = (new CompactSerializer())->unserialize($jwt);
        $verifier = new JWSVerifier(new AlgorithmManager([new Ed25519()]));

        $this->assertTrue($verifier->verifyWithKey($jws, $jwk->toPublic(), 0));
        $this->assertFalse($verifier->verifyWithKey($jws, $jwkFactory->okp('Ed25519')->toPublic(), 0));
    }

    /**
     * @param array<string, mixed> $params
     */
    #[DataProvider('algorithmProvider')]
    public function testDifferentAlgorithms(string $algorithm, string $keyType): void
    {
        if ($keyType === 'secret') {
            $jwk = (new JWKFactory())->fromSecret(self::CLIENT_SECRET);
            $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, $algorithm, 300);
        } else {
            $privateKey = $this->generateRsaPrivateKey();
            $jwk = (new JWKFactory())->fromKey($privateKey);
            $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, $algorithm, 300);
        }

        $parsed = JWT::parse($jwt);
        $header = $parsed['header'];

        $this->assertSame($algorithm, $header['alg']);
    }

    /**
     * @return array<string, array<string, string>>
     */
    public static function algorithmProvider(): array
    {
        return [
            'HS256' => ['algorithm' => 'HS256', 'keyType' => 'secret'],
            'HS384' => ['algorithm' => 'HS384', 'keyType' => 'secret'],
            'HS512' => ['algorithm' => 'HS512', 'keyType' => 'secret'],
            'RS256' => ['algorithm' => 'RS256', 'keyType' => 'private'],
            'RS384' => ['algorithm' => 'RS384', 'keyType' => 'private'],
            'RS512' => ['algorithm' => 'RS512', 'keyType' => 'private'],
        ];
    }

    public function testCustomExpirationTime(): void
    {
        $expirationSeconds = 600; // 10 minutes
        $jwk = (new JWKFactory())->fromSecret(self::CLIENT_SECRET);

        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'HS256', $expirationSeconds);

        $parsed = JWT::parse($jwt);
        $payload = $parsed['payload'];

        // Verify the expiration time is approximately 10 minutes from issued time
        $expectedExp = $payload['iat'] + $expirationSeconds;
        $this->assertSame($expectedExp, $payload['exp']);
    }

    public function testUniqueJti(): void
    {
        $jwk = (new JWKFactory())->fromSecret(self::CLIENT_SECRET);
        $jwt1 = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'HS256', 300);

        $jwt2 = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'HS256', 300);

        $parsed1 = JWT::parse($jwt1);
        $parsed2 = JWT::parse($jwt2);

        $this->assertNotSame($parsed1['payload']['jti'], $parsed2['payload']['jti']);
    }

    public function testJwkWithKeyId(): void
    {
        $privateKey = $this->generateRsaPrivateKey();
        $jwk = (new JWKFactory())->fromKey($privateKey, null, ['kid' => 'test-key-id']);

        $jwt = $this->generator->generateJwt(self::CLIENT_ID, self::AUDIENCE, $jwk, 'RS256', 300);

        $parsed = JWT::parse($jwt);
        $header = $parsed['header'];

        $this->assertSame('test-key-id', $header['kid']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->generator = new JwtClientAssertionGenerator(new SimpleClock());
    }

    private function generateRsaPrivateKey(): string
    {
        $keyResource = openssl_pkey_new([
            'digest_alg' => 'sha256',
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        openssl_pkey_export($keyResource, $privateKey);

        return $privateKey;
    }
}
