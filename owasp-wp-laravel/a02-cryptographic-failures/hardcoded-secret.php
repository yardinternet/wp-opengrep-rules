<?php
// ruleid: hardcoded-secret
$api_key = 'sk_9f8a7b6c5d4e3f2a1b0c';
// ruleid: hardcoded-secret
define('YUNITS_CLIENT_SECRET', 'a8F3kL9qZ2mX7vB1');
$config = [
    // ruleid: hardcoded-secret
    'client_secret' => 'Zx81Kq09PlMn22Hh',
];
class Api {
    // ruleid: hardcoded-secret
    private $apiKey = 'e3b0c44298fc1c149afbf4c8996fb924';
}
// ok: hardcoded-secret
$api_key = get_option('laposta_api_key');
// ok: hardcoded-secret
define('OWC_SIGNICAT_CLIENT_SECRET', getenv('SIGNICAT_SECRET'));
// ok: hardcoded-secret
$fields = ['client_secret' => 'owc_signicat_client_secret'];
class Signer {
    // ruleid: hardcoded-secret
    const SIGNING_KEY = 'NotReal0Test1Key2Value3';
}
// ruleid: hardcoded-secret
define('AUTH_SALT', 'n0tR3al-t3st-s4lt-v4lue');
// ok: hardcoded-secret
$password = 'your-password-here-123';
// ok: hardcoded-secret
$api_key = env('MAILCHIMP_API_KEY');
// ok: hardcoded-secret
$fields = ['api_key' => 'mailchimp_api_key'];
// ok: hardcoded-secret
$token = 'access_token_name';
// ok: hardcoded-secret
define('PLUGIN_SECRET', 'xxxx-xxxx-xxxx-1234');
// ok: hardcoded-secret
$client_secret = '';
