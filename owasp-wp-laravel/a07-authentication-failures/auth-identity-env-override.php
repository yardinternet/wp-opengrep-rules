<?php
class Kvk {
    public function kvk() {
        // ruleid: auth-identity-env-override
        if ($fake = getenv('OWC_KVK_PREFILL_FAKE_KVK')) { return $fake; }
        if ('local' === wp_get_environment_type()) {
            // ok: auth-identity-env-override
            return getenv('OWC_KVK_PREFILL_FAKE_KVK');
        }
        // ruleid: auth-identity-env-override
        $fakeKvk = $_ENV['OWC_KVK_PREFILL_FAKE_KVK'] ?? '';
        // ruleid: auth-identity-env-override
        $session->set('bsn', encrypt(env('DIGID_FAKE_SESSION', '')));
        // ok: auth-identity-env-override
        $fakeSession = env('DIGID_FAKE_SESSION', '');
    }
    public function bsn() {
        // ruleid: auth-identity-env-override
        return $_SERVER['DIGID_MOCK_BSN'] ?? $this->session->get('bsn');
    }
    public function subject() {
        // ruleid: auth-identity-env-override
        $bsn = defined('OWC_DEBUG_BSN') ? constant('OWC_DEBUG_BSN') : null;
        if (wp_get_environment_type() === 'local' && getenv('DIGID_BYPASS')) {
            // ok: auth-identity-env-override
            $bsn = getenv('DIGID_BYPASS');
        }
        // ok: auth-identity-env-override
        $endpoint = env('DIGID_IDP_URL', '');
    }
}
