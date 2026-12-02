<?php

namespace Atwx\SilverGateManager\Tests\Unit;

use SilverStripe\Dev\SapphireTest;
use Atwx\SilverGateManager\Models\ManagedSite;
use Atwx\SilverGateManager\Services\CryptographyService;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use SilverStripe\Security\PermissionFailureException;

final class ManagedSiteTest extends SapphireTest
{
    protected $usesDatabase = true;

    public function testWriteAndRetrieveByDomain(): void
    {
        $site = ManagedSite::create(['Domain' => 'Example.COM/']);
        $this->assertFalse($site->isInDB());

        $site->write();
        $this->assertTrue($site->isInDB());

        // onBeforeWrite should lowercase and trim trailing slash
        $this->assertSame('example.com', $site->Domain);

        $fetched = ManagedSite::getByDomain('example.com');
        $this->assertNotNull($fetched);
        $this->assertSame($site->ID, $fetched->ID);
    }

    public function testKeyPairGeneratedOnFirstWrite(): void
    {
        $site = ManagedSite::create(['Domain' => 'kp-test.example']);
        $site->write();

        $this->assertNotEmpty($site->PublicKey, 'PublicKey should be set on first write');
        $this->assertNotEmpty($site->PrivateKey, 'PrivateKey should be set on first write');
    }

    public function testGetClientLoginUrlContainsEncodedJwt(): void
    {
        $site = ManagedSite::create(['Domain' => 'jwt.example']);
        $site->write();

        $url = $site->getClientLoginUrl();
        $this->assertStringContainsString('https://jwt.example/', $url);

        // The token part is the last path segment; extract and url-decode then base64-decode
        $parts = explode('/', $url);
        $encoded = end($parts);
        $decoded = base64_decode(urldecode($encoded));

        // A JWT has two dots separating header.payload.signature
        $this->assertIsString($decoded);
        $this->assertGreaterThanOrEqual(2, substr_count($decoded, '.'), 'Decoded client token should look like a JWT');
    }

    public function testGetManagerLoginUrlIncludesSiteIdAndSecurity(): void
    {
        $site = ManagedSite::create(['Domain' => 'mgr.example']);
        $site->write();

        $url = $site->getManagerLoginUrl();
        $this->assertStringContainsString('login/' . $site->ID, $url);
        $this->assertStringContainsString('SecurityID=', $url);
    }

    public function testValidateRequiresDomain(): void
    {
        $site = ManagedSite::create([]);
        $result = $site->validate();
        $this->assertFalse($result->isValid());
        $this->assertNotEmpty($result->getMessages());
    }

    public function testGenerateJwtReturnsDecodableTokenWithConfiguredExpiration(): void
    {
        $site = ManagedSite::create(['Domain' => 'jwtsite.example']);
        $site->write();

        $this->assertNotEmpty($site->PrivateKey, 'PrivateKey must be present to generate JWT');
        $this->assertNotEmpty($site->PublicKey, 'PublicKey must be present to decode JWT');

        // Temporarily set a deterministic expiration seconds value
        $origExp = CryptographyService::config()->get('jwt_expiration_seconds');
        CryptographyService::config()->set('jwt_expiration_seconds', 77);

        try {
            $before = time();
            $jwt = $site->generateJwt();
            $this->assertIsString($jwt);

            $service = CryptographyService::singleton();
            $algorithm = $service->config()->get('jwt_algorithm') ?: 'RS256';

            $decoded = JWT::decode($jwt, new Key($site->PublicKey, $algorithm));

            $this->assertTrue(isset($decoded->iat));
            $this->assertTrue(isset($decoded->exp));

            $iat = (int)($decoded->iat ?? 0);
            $exp = (int)($decoded->exp ?? 0);

            $this->assertGreaterThanOrEqual($before, $iat, 'iat should be at or after generation start');
            $this->assertLessThanOrEqual($before + 5, $iat, 'iat should be within a few seconds of now');

            $this->assertEquals($iat + 77, $exp, 'exp should equal iat + configured jwt_expiration_seconds');
        } finally {
            CryptographyService::config()->set('jwt_expiration_seconds', $origExp);
        }
    }

    public function testDoRegenerateKeyPairRequiresPermissionAndRegenerates(): void
    {
        $site = ManagedSite::create(['Domain' => 'regen.example']);
        $site->write();

        $oldPublic = $site->PublicKey;
        $oldPrivate = $site->PrivateKey;

        $this->logOut();
        // When not logged in with edit permission, calling should throw
        $this->expectException(PermissionFailureException::class);
        $site->doRegenerateKeyPair();

        // Now log in with the edit permission and try again
        $this->logInWithPermission(ManagedSite::PERMISSION_EDIT);
        $result = $site->doRegenerateKeyPair();
        $this->assertStringContainsString('Key pair regenerated', (string)$result);

        // Reload from DB to ensure write persisted
        $reloaded = ManagedSite::get()->byID($site->ID);
        $this->assertNotNull($reloaded);
        $this->assertNotEmpty($reloaded->PublicKey);
        $this->assertNotEmpty($reloaded->PrivateKey);

        $this->assertNotEquals($oldPublic, $reloaded->PublicKey, 'PublicKey should be changed after regeneration');
        $this->assertNotEquals($oldPrivate, $reloaded->PrivateKey, 'PrivateKey should be changed after regeneration');
    }

    public function testGetCMSActionsRespectsPermissions(): void
    {
        $site = ManagedSite::create(['Domain' => 'actions.example']);
        $site->write();

        $this->logOut();

        // No permissions: expect no custom actions/links
        $actions = @$site->getCMSActions();
        $linkCount = 0;
        $customCount = 0;
        foreach ($actions as $action) {
            if (str_contains($action->getName(), 'goToLogin')) {
                $linkCount++;
            }
            if (str_contains($action->getName(), 'doRegenerateKeyPair')) {
                $customCount++;
            }
        }
        $this->assertSame(0, $linkCount, 'No login links when permission missing');
        $this->assertSame(0, $customCount, 'No regenerate actions when permission missing');

        // With login permission: expect login link but not regenerate action
        $this->logInWithPermission(ManagedSite::PERMISSION_LOGIN);
        $actions = @$site->getCMSActions();
        $linkCount = $customCount = 0;
        foreach ($actions as $action) {
            if (str_contains($action->getName(), 'goToLogin')) {
                $linkCount++;
            }
            if (str_contains($action->getName(), 'doRegenerateKeyPair')) {
                $customCount++;
            }
        }
        $this->assertGreaterThanOrEqual(1, $linkCount, 'Login link should be present when login permission granted');
        $this->assertSame(0, $customCount, 'Regenerate action should not be present without edit permission');
        $this->logOut();

        // With edit permission: expect regenerate action but not login link
        $this->logInWithPermission(ManagedSite::PERMISSION_EDIT);
        $actions = @$site->getCMSActions();
        $linkCount = $customCount = 0;
        foreach ($actions as $action) {
            if (str_contains($action->getName(), 'goToLogin')) {
                $linkCount++;
            }
            if (str_contains($action->getName(), 'doRegenerateKeyPair')) {
                $customCount++;
            }
        }
        $this->assertSame(0, $linkCount, 'Login link should not be present without login permission');
        $this->assertGreaterThanOrEqual(1, $customCount, 'Regenerate action should be present when edit permission granted');
        $this->logOut();
    }

    public function testAcceptsHostAllowsDomainAndSubdomainsOnly(): void
    {
        $site = ManagedSite::create(['Domain' => 'www.tenants.example']);

        $this->assertTrue($site->acceptsHost('www.tenants.example'));
        $this->assertTrue($site->acceptsHost('tenants.example'));
        $this->assertTrue($site->acceptsHost('ACME.tenants.example.'));
        $this->assertTrue($site->acceptsHost('a.b.tenants.example'));

        $this->assertFalse($site->acceptsHost('eviltenants.example'));
        $this->assertFalse($site->acceptsHost('tenants.example.evil.com'));
        $this->assertFalse($site->acceptsHost('evil.com/acme.tenants.example'));
        $this->assertFalse($site->acceptsHost('user@acme.tenants.example'));
        $this->assertFalse($site->acceptsHost('acme.tenants.example:8080'));
        $this->assertFalse($site->acceptsHost(''));
    }

    public function testGetClientLoginUrlUsesAcceptedHost(): void
    {
        $site = ManagedSite::create(['Domain' => 'multi.example']);
        $site->write();

        $this->assertStringStartsWith('https://acme.multi.example/_silvergateclient/token/', $site->getClientLoginUrl('acme.multi.example'));
        $this->assertStringStartsWith('https://multi.example/_silvergateclient/token/', $site->getClientLoginUrl());

        $this->expectException(\InvalidArgumentException::class);
        $site->getClientLoginUrl('other.example');
    }
}
