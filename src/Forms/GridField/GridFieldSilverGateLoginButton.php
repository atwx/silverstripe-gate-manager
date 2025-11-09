<?php

namespace Atwx\SilverGateManager\Forms\GridField;

use Atwx\SilverGateManager\Controllers\LoginController;
use LeKoala\CmsActions\GridFieldCustomLink;


class GridFieldSilverGateLoginButton extends GridFieldCustomLink
{
    protected $extraClass = [
        'btn--icon-large' => true
    ];

    public function __construct($name, $title, $icon = 'shield')
    {
        parent::__construct($name, $title, $icon);
    }

    public function getLink($gridField, $record, $columnName)
    {
        return LoginController::getLoginLink($record);
    }
}