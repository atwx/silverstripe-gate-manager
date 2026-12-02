<?php

namespace Atwx\SilverGateManager\Controllers;
use Atwx\SilverGateManager\Models\ManagedSite;
use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\SecurityToken;

class LoginController extends Controller
{
    private static string $url_segment = '_silvergatemanager';

    private static array $allowed_actions = [
        'login'
    ];

    private static array $url_handlers = [
        'login/$siteId' => 'login'
    ];

    public function index() {
        return $this->httpError(404);
    }

    public function login(HTTPRequest $request)
    {
        if(!SecurityToken::inst()->checkRequest($request)) {
            return $this->httpError(403, 'Invalid SecurityID parameter');
        }

        $siteId = $request->param('siteId') ?? 0;
        $site = ManagedSite::get()->byID($siteId);
        if(!$site) {
            return $this->httpError(400, 'Invalid siteId parameter');
        }

        if(!$site->canLogin()) {
            return $this->httpError(403, 'You do not have permission to login to this site.');
        }

        // Optional subdomain of the site to log in to, e.g. a tenant domain
        $host = (string) $request->getVar('host');
        if($host !== '' && !$site->acceptsHost($host)) {
            return $this->httpError(400, 'Invalid host parameter');
        }

        return $this->redirect($site->getClientLoginUrl($host ?: null));
    }

    public static function getLoginLink(ManagedSite $site, ?string $host = null): string
    {
        $controller = Injector::inst()->get(self::class);
        $url = $controller->Link('login/' . $site->ID);
        $token = SecurityToken::inst()->getValue();
        $params = [
            'SecurityID' => $token
        ];
        if($host !== null && $host !== '' && ManagedSite::normaliseHost($host) !== ManagedSite::normaliseHost((string) $site->Domain)) {
            $params['host'] = ManagedSite::normaliseHost($host);
        }
        $params = http_build_query($params);
        return $url . '?' . $params;
    }
}