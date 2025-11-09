<?php

namespace Atwx\SilverGateManager\Admins;
use Atwx\SilverGateManager\Forms\GridField\GridFieldSilverGateLoginButton;
use SilverStripe\Admin\ModelAdmin;
use Atwx\SilverGateManager\Models\ManagedSite;
use SilverStripe\Forms\Form;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;

class SilvergateAdmin extends ModelAdmin
{
    private static string $menu_title = 'SilverGate Manager';

    private static string $url_segment = 'silvergatemanager';

    private static array $managed_models = [
        ManagedSite::class,
    ];

    private static ?string $menu_icon_class = 'font-icon-user-lock';

    public static function getRequiredPermissions(): array|string|false
    {
        return false;
    }

    public function alternateAccessCheck(Member $user): bool
    {
        return Permission::check(ManagedSite::PERMISSION_VIEW) || Permission::check(ManagedSite::PERMISSION_EDIT);
    }

    public function getGridFieldFrom(Form $form)
    {
        return $form->Fields()->dataFieldByName($this->sanitiseClassName($this->modelClass));
    }

    public function getEditForm($id = null, $fields = null)
    {
        $form = parent::getEditForm($id, $fields);

        $gridfield = $this->getGridFieldFrom($form);

        if ($this->modelClass == ManagedSite::class) {
            if(Permission::check(ManagedSite::PERMISSION_LOGIN)) {
                $loginButton = new GridFieldSilverGateLoginButton('goToLogin', 'Login');
                $gridfield->getConfig()->addComponent($loginButton);
            }
        }

        return $form;
    }
}