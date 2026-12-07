<?php
class DigiD {
    public function getBsn() {
        // ruleid: auth-identity-hardcoded
        return '900198424';
        return $this->session->get('bsn');
    }
    public function getBsn2() {
        // ok: auth-identity-hardcoded
        return $this->session->get('bsn');
    }
}
class EherkenningSession {
    public function kvkNumber(): string {
        // ruleid: auth-identity-hardcoded
        return "12345678";
    }
    public function getBsnInt(): int {
        // ruleid: auth-identity-hardcoded
        return 900198424;
    }
    public function getUserData(): array {
        // ruleid: auth-identity-hardcoded
        return ['bsn' => 123456782, 'name' => 'Test'];
    }
    public function getUserTimeout(): int {
        // ok: auth-identity-hardcoded
        return 1700000000;
    }
    public function getUserPort(): int {
        // ok: auth-identity-hardcoded
        return 8080;
    }
    public function getUserSettings(): array {
        // ok: auth-identity-hardcoded
        return ['expires' => 123456782];
    }
    public function getSchemaVersion(): string {
        // ok: auth-identity-hardcoded
        return '20240101';
    }
    public function getBsnPlaceholder(): string {
        // ok: auth-identity-hardcoded
        return '000000000x';
    }
}
