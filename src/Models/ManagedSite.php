<?php

namespace Atwx\SilverGateManager\Models;

use Atwx\SilverGateManager\Controllers\LoginController;
use Atwx\SilverGateManager\Services\CryptographyService;
use LeKoala\CmsActions\CustomAction;
use LeKoala\CmsActions\CustomLink;
use SilverStripe\Control\Controller;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Forms\LiteralField;
use SilverStripe\Forms\ReadonlyField;
use SilverStripe\Forms\Validation\CompositeValidator;
use SilverStripe\Forms\Validation\RequiredFieldsValidator;
use SilverStripe\ORM\DataObject;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\TextField;
use SilverStripe\Security\Permission;
use SilverStripe\Security\PermissionFailureException;
use SilverStripe\Security\PermissionProvider;
use Symfony\Component\Yaml\Yaml;

class ManagedSite extends DataObject implements PermissionProvider
{
	private static string $table_name = 'SilverGateManager_ManagedSite';

	private static array $db = [
		'Domain' => 'Varchar(1000)',
		'PublicKey' => 'Text',
		'PrivateKey' => 'Text',
	];

	private static array $summary_fields = [
		'Domain' => 'Domain'
	];

	private static array $field_labels = [
		'Domain' => 'Domain',
		'PublicKey' => 'Public key',
		'PrivateKey' => 'Private key',
	];

	private static array $searchable_fields = [
		'Domain',
	];

    public const string PERMISSION_VIEW = 'SILVERGATE_VIEW_SITES';
    public const string PERMISSION_EDIT = 'SILVERGATE_EDIT_SITES';
    public const string PERMISSION_LOGIN = 'SILVERGATE_LOGIN';

	public function getCMSFields(): FieldList
	{
		$fields = parent::getCMSFields();

		$fields->removeByName('PublicKey');
		$fields->removeByName('PrivateKey');

		$fields->addFieldsToTab('Root.Main', [
			TextField::create('Domain', _t(__CLASS__ . '.Domain', 'Domain'))
				->setDescription('The site domain (e.g. example.com)')
		]);

        if($this->isInDb()) {
            $fields->addFieldsToTab('Root.Main', [
                ReadonlyField::create('PublicKey', _t(__CLASS__ . '.PublicKey', 'Public key'))
                    ->setDescription('Public key used for authentication or verification.')
            ]);
            if($this->canEdit()) {
                $fields->addFieldsToTab('Root.Secrets', [
                    ReadonlyField::create('PrivateKey', _t(__CLASS__ . '.PrivateKey', 'Private key'))
                        ->setDescription('Private key. Keep this confidential.')
                ]);
            }
            $fields->addFieldsToTab('Root.Help', [
                LiteralField::create(
                    'HelpText',
                    '<p>To configure your managed site, use the following configuration code on the managed site:</p>'
                ),
                LiteralField::create(
                    'ClientCode',
                    '<pre>' . Yaml::dump([
                        'Atwx\SilverGateClient\Services\TokenService' => [
                            'public_key' => $this->PublicKey,
                        ]
                    ], flags: Yaml::DUMP_MULTI_LINE_LITERAL_BLOCK, indent: 2) . '</pre>'
                ),
                LiteralField::create(
                    'HelpTextEnv',
                    '<p>Alternatively, add the public key to your .env file on the managed site:</p>'
                ),
                LiteralField::create(
                    'ClientCodeEnv',
                    '<pre style="max-width: 500px;display: block;padding-bottom: 1em;">SILVERGATECLIENT_PUBLIC_KEY="' . str_replace("\n", "\\n", $this->PublicKey) . '"</pre>'
                ),
            ]);
        }

		return $fields;
	}

    public static function getByDomain(string $domain): ?static
    {
        return self::get()->filter('Domain', $domain)->first();
    }

    public function getCMSCompositeValidator(): CompositeValidator
    {
        $validator = parent::getCMSCompositeValidator();
        $validator->addValidator(RequiredFieldsValidator::create(['Domain']));
        return $validator;
    }

    public function validate(): ValidationResult
    {
        $result = parent::validate();
        if (empty($this->Domain)) {
            $result->addError('The Domain field cannot be empty.');
        }
        return $result;
    }

    public function getCMSActions()
    {
        $actions = parent::getCMSActions();

        if(!$this->isInDb()) {
            return $actions;
        }

        if($this->canLogin()) {
            $actions->push(
                CustomLink::create("goToLogin", "Login")
                    ->setLink(
                        $this->getManagerLoginUrl()
                    )
                    ->setNewWindow(true)
            );
        }
        if($this->canEdit()) {
            $actions->push(
                CustomAction::create("doRegenerateKeyPair", "Regenerate Key Pair")
                    ->setConfirmation('Careful, this will invalidate the old key pair! Are you sure?')
                    ->setButtonType('danger')
                    ->setShouldRefresh(true)
            );
        }
        return $actions;
    }

    public function goToLogin() {
        return Controller::curr()->redirect($this->getManagerLoginUrl());
    }

    public function doRegenerateKeyPair() {
        if(!$this->canEdit()) {
            throw new PermissionFailureException(
                'You do not have permission to regenerate the key pair.'
            );
        }
        $this->setKeyPair($this->generateKeyPair());
        $this->write();
        return "Key pair regenerated.";
    }

	protected function onBeforeWrite(): void
	{
		parent::onBeforeWrite();

		if ($this->Domain) {
			$this->Domain = strtolower(trim((string)$this->Domain));
			$this->Domain = rtrim($this->Domain, '/');
		}

        if(!$this->isInDB()) {
            $this->setKeyPair($this->generateKeyPair());
        }
	}

    public function setKeyPair(KeyPair $keyPair): void
    {
        $this->PublicKey = $keyPair->getPublicKey();
        $this->PrivateKey = $keyPair->getPrivateKey();
    }

    public function generateJwt(): string
    {
        return CryptographyService::singleton()->generateJwt(
            privateKey: $this->PrivateKey,
            issuedAt: time()
        );
    }

    /**
     * Manager link that logs into the site. $host may name a subdomain of the
     * site's domain (see acceptsHost()) to log in there instead, e.g. a tenant
     * domain of a multi-tenant installation.
     */
    public function getManagerLoginUrl(?string $host = null): string
    {
        return LoginController::getLoginLink($this, $host);
    }

    /**
     * Client URL carrying a fresh JWT. The token goes to $host when given,
     * which must be accepted by acceptsHost(), else to the site's domain.
     */
    public function getClientLoginUrl(?string $host = null): string
    {
        $target = $this->Domain;
        if ($host !== null && $host !== '') {
            if (!$this->acceptsHost($host)) {
                throw new \InvalidArgumentException('Host is not part of this managed site: ' . $host);
            }
            $target = static::normaliseHost($host);
        }
        $jwt = $this->generateJwt();
        $base64Jwt = base64_encode($jwt);
        $url = 'https://' . $target . '/_silvergateclient/token/' . urlencode($base64Jwt);
        return $url;
    }

    /**
     * Whether a login token may be sent to $host: the site's own domain or any
     * subdomain of it (ignoring a leading "www." of the domain). A token is a
     * login, so it must never reach a host outside the site's domain.
     */
    public function acceptsHost(string $host): bool
    {
        $host = static::normaliseHost($host);
        $domain = static::normaliseHost((string) $this->Domain);
        if ($host === '' || $domain === '') {
            return false;
        }
        $base = str_starts_with($domain, 'www.') ? substr($domain, 4) : $domain;
        $accepted = $host === $domain || $host === $base || str_ends_with($host, '.' . $base);
        $this->extend('updateAcceptsHost', $accepted, $host);
        return $accepted;
    }

    /**
     * Lower-case host name without trailing dot; empty for anything that is
     * not a plain host name (ports, paths, user info, ...).
     */
    public static function normaliseHost(string $host): string
    {
        $host = rtrim(strtolower(trim($host)), '.');
        if (!preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $host)) {
            return '';
        }
        return $host;
    }

    protected function generateKeyPair(): KeyPair
    {
        $keyPair = CryptographyService::singleton()->generateKeyPair();
        $this->extend('updateGeneratedKeyPair', $keyPair);
        return $keyPair;
    }

    public function providePermissions(): array
    {
        $permissions = [
            static::PERMISSION_VIEW => [
                'name' => 'View SilverGate sites in CMS Admin',
                'category' => 'SilverGate Manager',
                'help' => 'Allows viewing SilverGate managed sites',
                'sort' => 0
            ],
            static::PERMISSION_LOGIN => [
                'name' => 'Login to SilverGate sites',
                'category' => 'SilverGate Manager',
                'help' => 'Allows logging in to all managed SilverGate sites',
                'sort' => 1
            ],
            static::PERMISSION_EDIT => [
                'name' => 'Create/Edit SilverGate sites',
                'category' => 'SilverGate Manager',
                'help' => 'Allows creating and editing SilverGate managed sites',
                'sort' => 2
            ]
        ];

        return $permissions;
    }

    public function canView($member = null): bool
    {
        return Permission::check(static::PERMISSION_VIEW, 'any', $member);
    }

    public function canCreate($member = null, $context = []): bool
    {
        return Permission::check(static::PERMISSION_EDIT, 'any', $member);
    }

    public function canEdit($member = null): bool
    {
        return Permission::check(static::PERMISSION_EDIT, 'any', $member);
    }

    public function canDelete($member = null): bool
    {
        return Permission::check(static::PERMISSION_EDIT, 'any', $member);
    }

    public function canLogin($member = null): bool
    {
        return Permission::check(static::PERMISSION_LOGIN, 'any', $member);
    }
}

