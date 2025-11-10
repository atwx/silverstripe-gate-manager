<?php

namespace Atwx\SilverGateManager\Tests\Unit;

use Atwx\SilverGateManager\Services\CryptographyService;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use SilverStripe\Dev\SapphireTest;

final class CryptographyServiceTest extends SapphireTest
{
    public function testGenerateKeyPairReturnsValidKeys(): void
    {
        $service = CryptographyService::singleton();
        $pair = $service->generateKeyPair();

        $this->assertNotNull($pair);
        $this->assertIsString($pair->getPrivateKey());
        $this->assertIsString($pair->getPublicKey());
        $this->assertNotEmpty($pair->getPrivateKey());
        $this->assertNotEmpty($pair->getPublicKey());

        // Verify OpenSSL can read both keys
        $privateResource = openssl_pkey_get_private($pair->getPrivateKey());
        $publicResource = openssl_pkey_get_public($pair->getPublicKey());

        $this->assertTrue(
            is_resource($privateResource) || $privateResource instanceof \OpenSSLAsymmetricKey,
            'Private key should be loadable by OpenSSL'
        );
        $this->assertTrue(
            is_resource($publicResource) || $publicResource instanceof \OpenSSLAsymmetricKey,
            'Public key should be loadable by OpenSSL'
        );
    }

    public function testGenerateJwtEncodesPayloadAndIsDecodable(): void
    {
        $service = CryptographyService::singleton();
        $pair = $service->generateKeyPair();

        $issuedAt = time();
        $expiresAt = $issuedAt + 120;
        $payload = ['sub' => 'user-42', 'role' => 'tester'];

        $jwt = $service->generateJwt($pair->getPrivateKey(), $payload, $issuedAt, $expiresAt);

        $this->assertIsString($jwt);
        $this->assertNotEmpty($jwt);

        // Decode using the public key and the algorithm configured on the service
        $algorithm = $service->config()->get('jwt_algorithm') ?: 'RS256';
        $decoded = JWT::decode($jwt, new Key($pair->getPublicKey(), $algorithm));

        // The decoded token is returned as an object
        $this->assertEquals('user-42', $decoded->sub ?? null);
        $this->assertEquals('tester', $decoded->role ?? null);
        $this->assertEquals($issuedAt, $decoded->iat ?? null);
        $this->assertEquals($expiresAt, $decoded->exp ?? null);
    }

    public function testConfigurablePropertiesAffectBehavior(): void
    {
        // Save original config so we can restore it
        $origOptions = CryptographyService::config()->get('openssl_pkey_options');
        $origAlg = CryptographyService::config()->get('jwt_algorithm');
        $origExp = CryptographyService::config()->get('jwt_expiration_seconds');

        try {
            // Increase RSA key size via config and ensure generated key reflects it
            CryptographyService::config()->set('openssl_pkey_options', [
                'private_key_bits' => 4096,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);

            $service = new CryptographyService();
            $pair = $service->generateKeyPair();
            $privateRes = openssl_pkey_get_private($pair->getPrivateKey());
            $details = openssl_pkey_get_details($privateRes);
            $this->assertGreaterThanOrEqual(4096, $details['bits'] ?? 0, 'Configured private_key_bits should affect generated key size');

            // Change JWT algorithm and expiration via config
            CryptographyService::config()->set('jwt_algorithm', 'RS512');
            CryptographyService::config()->set('jwt_expiration_seconds', 321);

            $issuedAt = time();
            $jwt = $service->generateJwt($pair->getPrivateKey(), ['cfg' => 'test'], $issuedAt, null);

            // Decode with the configured algorithm to validate signature and exp
            $decoded = JWT::decode($jwt, new Key($pair->getPublicKey(), 'RS512'));
            $this->assertEquals($issuedAt + 321, $decoded->exp ?? null, 'Configured jwt_expiration_seconds should set exp when expiresAt not provided');
        } finally {
            // Restore original config
            CryptographyService::config()->set('openssl_pkey_options', $origOptions);
            CryptographyService::config()->set('jwt_algorithm', $origAlg);
            CryptographyService::config()->set('jwt_expiration_seconds', $origExp);
        }
    }
}
