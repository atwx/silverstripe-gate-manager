<?php
declare(strict_types=1);

use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Security\SecurityToken;
use Atwx\SilverGateManager\Controllers\LoginController;
use Atwx\SilverGateManager\Models\ManagedSite;

final class LoginControllerTest extends FunctionalTest
{
    protected $usesDatabase = true;
    protected $autoFollowRedirection = false;

    public function setUp(): void
    {
        parent::setUp();
        SecurityToken::enable();
    }

    public function testLoginRejectsInvalidSecurityToken(): void
    {
        $url = LoginController::create()->Link('login/1') . '?SecurityID=invalid';
        $response = $this->get($url);

        $this->assertInstanceOf(HTTPResponse::class, $response);
        $this->assertEquals(403, $response->getStatusCode());
        $this->assertStringContainsString('Invalid SecurityID parameter', (string)$response->getBody());
    }

    public function testLoginRejectsInvalidSiteId(): void
    {
        $token = SecurityToken::inst()->getValue();
        $url = LoginController::create()->Link('login/999999') . '?SecurityID=' . $token;
        $response = $this->get($url);

        $this->assertInstanceOf(HTTPResponse::class, $response);
        $this->assertEquals(400, $response->getStatusCode());
        $this->assertStringContainsString('Invalid siteId parameter', (string)$response->getBody());
    }

    public function testLoginRejectsWhenNoPermission(): void
    {
        $site = ManagedSite::create(['Domain' => 'loginperm.example']);
        $site->write();

        $this->logOut();
        $token = SecurityToken::inst()->getValue();
        $url = LoginController::create()->Link('login/' . $site->ID) . '?SecurityID=' . $token;
        $response = $this->get($url);

        $this->assertInstanceOf(HTTPResponse::class, $response);
        $this->assertEquals(403, $response->getStatusCode());
        $this->assertStringContainsString('You do not have permission to login to this site', (string)$response->getBody());
    }

    public function testLoginRedirectsToClientLoginUrlWhenPermitted(): void
    {
        $site = ManagedSite::create(['Domain' => 'success.example']);
        $site->write();

        // Grant login permission
        $this->logInWithPermission(ManagedSite::PERMISSION_LOGIN);

        $token = SecurityToken::inst()->getValue();
        $url = LoginController::create()->Link('login/' . $site->ID) . '?SecurityID=' . $token;
        $response = $this->get($url);

        $this->assertInstanceOf(HTTPResponse::class, $response);
        $this->assertTrue(in_array($response->getStatusCode(), [301, 302]), 'Expected redirect status');

        $location = $response->getHeader('Location');
        $this->assertNotEmpty($location);
        $this->assertSame($site->getClientLoginUrl(), $location);
    }

    public function testGetLoginLinkContainsSecurityAndSiteId(): void
    {
        $site = ManagedSite::create(['Domain' => 'link.example']);
        $site->write();

        $link = LoginController::getLoginLink($site);
        $this->assertStringContainsString('login/' . $site->ID, $link);
        $this->assertStringContainsString('SecurityID=', $link);
        // should contain the controller url segment
        $this->assertStringContainsString('_silvergatemanager', $link);
    }
}
