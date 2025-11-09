<?php

namespace Atwx\SilverGateManager\Services;

use Atwx\SilverGateManager\Models\KeyPair;
use Firebase\JWT\JWT;
use OpenSSLAsymmetricKey;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Extensible;
use SilverStripe\Core\Injector\Injectable;

class CryptographyService
{
    use Configurable;
    use Injectable;
    use Extensible;

    /**
     * Options for OpenSSL key pair generation.
     * 
     * @config
     */
    private static array $openssl_pkey_options = [
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA
    ];

    /**
     * JWT Algorithm to use for encoding tokens.
     * Supported algorithms are 'ES384','ES256', 'ES256K', 'HS256', 'HS384', 'HS512', 'RS256', 'RS384', and 'RS512'
     * 
     * @config
     */
    private static string $jwt_algorithm = 'RS256';

    /**
     * JWT expiration time in seconds.
     * 
     * @config
     */
    private static int $jwt_expiration_seconds = 60;

    public function generatePrivateKey(): OpenSSLAsymmetricKey
    {
        $privateKey = openssl_pkey_new($this->getOpenSSLPKeyOptions());
        if(!$privateKey) {
            throw new \RuntimeException('Failed to generate private key: ' . openssl_error_string());
        }
        return $privateKey;
    }

    public function generatePublicKey(OpenSSLAsymmetricKey $privateKey): OpenSSLAsymmetricKey
    {
        $publicKeyString = openssl_pkey_get_details($privateKey) ?: '';
        $publicKey = openssl_pkey_get_public($publicKeyString['key'] ?? '');
        if(!$publicKey) {
            throw new \RuntimeException('Failed to extract public key: ' . openssl_error_string());
        }
        return $publicKey;
    }

    public function generateKeyPair(): KeyPair
    {
        $privateKey = $this->generatePrivateKey();
        $publicKey = $this->generatePublicKey($privateKey);
        openssl_pkey_export($privateKey, $privateKeyPEM);
        $publicKeyPEM = openssl_pkey_get_details($publicKey)['key'];

        return new KeyPair(privateKey: $privateKeyPEM, publicKey: $publicKeyPEM);
    }

    protected function getOpenSSLPKeyOptions(): array
    {
        $config = $this->config()->get('openssl_pkey_options');
        $this->extend('updateOpenSSLPKeyOptions', $config);
        return $config;
    }

    public function generateJwt(string $privateKey, array $payload = [], ?int $issuedAt = null, ?int $expiresAt = null): string {
        if($issuedAt) {
            $payload['iat'] = $issuedAt;
        }
        if($expiresAt) {
            $payload['exp'] = $expiresAt;
        } else if ($issuedAt && $this->config()->get('jwt_expiration_seconds')) {
            $payload['exp'] = $issuedAt + $this->config()->get('jwt_expiration_seconds');
        }
        $this->extend('updateJwtPayload', $payload);
        $algorithm = $this->config()->get('jwt_algorithm');
        $jwt = JWT::encode($payload, $privateKey, $algorithm);
        return $jwt;
    }
}