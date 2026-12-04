<?php
class Cryptor {
    public function encrypt($data) {
        // ruleid: weak-encryption
        return openssl_encrypt($data, 'aes-128-ctr', $this->key, 0, $this->iv);
    }
}
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'AES-256-ECB', $key);
// ruleid: weak-encryption
$k = openssl_decrypt($d, $this->cipher, php_uname(), 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'des-ede3-cbc', $key, 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, 'bf-cbc', $key, 0, $iv);
// ruleid: weak-encryption
$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, $key, 0, str_repeat("\0", 16));
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, $key, 0, substr(md5($key), 0, 16));
// ruleid: weak-encryption
$p = openssl_decrypt($d, $this->method, '', 0, $iv);
// ruleid: weak-encryption
$c = openssl_encrypt($d, $this->method, md5($_SERVER['HTTP_HOST']), 0, $iv);
// ok: weak-encryption
$c = openssl_encrypt($d, $this->method, $this->key, OPENSSL_RAW_DATA, random_bytes(12), $tag);
// ok: weak-encryption
$p = openssl_decrypt($d, $this->method, getenv('APP_CRYPT_KEY'), OPENSSL_RAW_DATA, $iv, $tag);
class EncryptThenMac {
    public function seal($data) {
        // ok: weak-encryption
        $c = openssl_encrypt($data, 'aes-256-cbc', $this->key, OPENSSL_RAW_DATA, $iv);
        if ($c !== false) {
            return $iv . $c . hash_hmac('sha256', $iv . $c, $this->mac_key, true);
        }
    }
    public function legacy($data) {
        // An HMAC in another method of the same file does not protect this ciphertext.
        // ruleid: weak-encryption
        return openssl_encrypt($data, 'aes-256-cbc', $this->key, 0, $iv);
    }
    public function pick($data) {
        $cipher = in_array('AES-256-GCM', openssl_get_cipher_methods(), true) ? 'AES-256-GCM' : null;
        // ok: weak-encryption
        return $cipher ? openssl_encrypt($data, $cipher, $this->key, 0, $iv, $tag) : openssl_encrypt($data, 'AES-256-CBC', $this->key, 0, $iv);
    }
}
$box = function ($data) use ($key) {
    // ok: weak-encryption
    return openssl_encrypt($data, 'aes-128-ctr', $key, 0, $iv) . sodium_crypto_auth($data, $key);
};
