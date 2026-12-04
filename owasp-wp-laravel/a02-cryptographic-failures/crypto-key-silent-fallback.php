<?php
class Crypt {
    public function __construct(string $encryption_key) {
        if (mb_strlen($encryption_key, '8bit') === 32) {
            $this->encryption_key = $encryption_key;
        } else {
            // ruleid: crypto-key-silent-fallback
            $this->encryption_key = '';
        }
    }
    public function decrypt($v) { return openssl_decrypt($v, 'AES-256-CBC', $this->encryption_key); }
}
class Signer {
    // ok: crypto-key-silent-fallback
    private string $hmac_secret = '';
    public function __construct(?string $secret) {
        if ($secret === null || strlen($secret) < 32) {
            // ruleid: crypto-key-silent-fallback
            $this->hmac_secret = null;
            return;
        }
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = $secret;
        // ok: crypto-key-silent-fallback
        $this->key_id = '';
    }
    public function setKey(string $key) {
        if (strlen($key) !== 32) {
            // ok: crypto-key-silent-fallback
            throw new InvalidArgumentException('Invalid key length');
        }
        // ruleid: crypto-key-silent-fallback
        $this->signingKey = "";
    }
    public function sign($v) { return hash_hmac('sha256', $v, $this->hmac_secret); }
    public function clear(): void {
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = null;
    }
    public function __destruct() {
        // ok: crypto-key-silent-fallback
        $this->signingKey = '';
    }
    public function logout() {
        // ok: crypto-key-silent-fallback
        $this->hmac_secret = null;
    }
}
class TransientCache {
    public function __construct() {
        // No crypto in this class; the Crypt class above does not make this a crypto key.
        // ok: crypto-key-silent-fallback
        $this->cache_key = '';
    }
}
