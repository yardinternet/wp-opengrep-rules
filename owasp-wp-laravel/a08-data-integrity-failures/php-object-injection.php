<?php
// ruleid: php-object-injection
$data = maybe_unserialize(stripslashes($_COOKIE['owc_form_state']));
$payload = openssl_decrypt(base64_decode($_GET['ats_token']), 'aes-256-cbc', $key, 0, $iv);
// ruleid: php-object-injection
$user = maybe_unserialize($payload);
class Crypt {
    public function decrypt(string $payload) {
        $decrypted = \openssl_decrypt($value, $this->cipher, $this->encryption_key, OPENSSL_RAW_DATA, $iv);
        // ruleid: php-object-injection
        return maybe_unserialize($decrypted);
    }
}
// ok: php-object-injection
$data = unserialize($_COOKIE['x'], ['allowed_classes' => false]);
// ok: php-object-injection
$data = unserialize($_COOKIE['x'], array('allowed_classes' => false));
// ok: php-object-injection
$data = unserialize($_POST['x'], ['allowed_classes' => [Foo::class, Bar::class]]);
// ruleid: php-object-injection
$data = unserialize($_POST['x'], ['max_depth' => 5]);
// ruleid: php-object-injection
$data = unserialize($_POST['x'], $options);
// ok: php-object-injection
$n = maybe_unserialize((int) $_GET['n']);
// ok: php-object-injection
$n = maybe_unserialize(intval($_GET['n']));
// ok: php-object-injection
$data = json_decode(wp_unslash($_COOKIE['x']), true);
// ruleid: php-object-injection
$state = unserialize(base64_decode($_POST['state']), ['allowed_classes' => true]);
$body = wp_remote_retrieve_body(wp_remote_get($endpoint));
// ruleid: php-object-injection
$items = unserialize($body);
// ok: php-object-injection
$settings = unserialize('a:1:{s:4:"mode";s:4:"list";}');
class WizardController {
    public function restore(Request $request) {
        // ruleid: php-object-injection
        $wizard = unserialize($request->input('wizard'));
    }
}
class SessionStore {
    public function restore() {
        return $this->decode($_COOKIE['myplugin_session'] ?? '');
    }
    private function decode($payload) {
        // ruleid: php-object-injection
        return maybe_unserialize(base64_decode($payload));
    }
}
