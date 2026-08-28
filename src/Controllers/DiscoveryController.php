<?php

namespace Atwx\SilverGateManager\Controllers;

use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;

/**
 * RFC 8414 authorization server metadata, the document a client reads before
 * it can start a flow.
 *
 * What is being protected is not this module's business, so the companion
 * document describing a resource lives with whatever offers that resource.
 */
class DiscoveryController extends Controller
{
    private static array $allowed_actions = [
        'index',
    ];

    protected function init(): void
    {
        Controller::init();
    }

    public function index(HTTPRequest $request): HTTPResponse
    {
        $response = HTTPResponse::create(
            json_encode(OAuthController::metadata(), JSON_UNESCAPED_SLASHES)
        );
        $response->addHeader('Content-Type', 'application/json');
        // Clients cache these; a short window keeps a rename from sticking.
        $response->addHeader('Cache-Control', 'public, max-age=300');

        return $response;
    }
}
