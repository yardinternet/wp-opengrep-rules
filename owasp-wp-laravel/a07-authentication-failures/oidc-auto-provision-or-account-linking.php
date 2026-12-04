<?php
// ruleid: oidc-auto-provision-or-account-linking
define('OIDC_LINK_EXISTING_USERS', true);
// ok: oidc-auto-provision-or-account-linking
define('OIDC_LINK_EXISTING_USERS', false);
// ruleid: oidc-auto-provision-or-account-linking
define('OIDC_CREATE_IF_DOES_NOT_EXIST', 1);
update_option('openid_connect_generic_settings', [
    'client_id' => 'example-client',
    // ruleid: oidc-auto-provision-or-account-linking
    'link_existing_users' => '1',
    // ok: oidc-auto-provision-or-account-linking
    'create_if_does_not_exist' => '0',
]);
