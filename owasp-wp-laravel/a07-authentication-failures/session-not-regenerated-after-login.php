<?php
function acs($nameId) {
    // ruleid: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = $nameId;
}
function acs2($nameId) {
    session_regenerate_id(true);
    // ok: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = $nameId;
}
function logout($session) {
    // ok: session-not-regenerated-after-login
    $session->set('bsn', '');
    // ok: session-not-regenerated-after-login
    $_SESSION['owc_digid_bsn'] = null;
}
function add_to_cart($items) {
    // ok: session-not-regenerated-after-login
    $_SESSION['cart'] = $items;
}
class EherkenningController {
    public function callback(Request $request) {
        // ruleid: session-not-regenerated-after-login
        $request->session()->put('eherkenning_kvk', $assertion->kvk());
    }
    public function callbackRegenerated(Request $request) {
        $request->session()->regenerate();
        // ok: session-not-regenerated-after-login
        $request->session()->put('eherkenning_kvk', $assertion->kvk());
    }
    public function oidc() {
        // ruleid: session-not-regenerated-after-login
        Session::put('oidc_user', $claims['sub']);
    }
    public function oidcMigrated() {
        Session::migrate(true);
        // ok: session-not-regenerated-after-login
        Session::put('oidc_user', $claims['sub']);
    }
    public function failed() {
        // ok: session-not-regenerated-after-login
        Session::put('oidc_user', null);
    }
}
