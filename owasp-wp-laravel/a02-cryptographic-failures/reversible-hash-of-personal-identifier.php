<?php
// ruleid: reversible-hash-of-personal-identifier
set_transient('zaken_' . md5($bsn), $zaken, HOUR_IN_SECONDS);
// ruleid: reversible-hash-of-personal-identifier
$key = hash('sha256', $this->getBsn());
// ok: reversible-hash-of-personal-identifier
$key = hash_hmac('sha256', $bsn, AUTH_KEY);
// ruleid: reversible-hash-of-personal-identifier
$ref = sha1($user->user_email);
// ruleid: reversible-hash-of-personal-identifier
$cache = 'kvk_' . hash('crc32b', $request->input('kvk_nummer'));
// ruleid: reversible-hash-of-personal-identifier
$id = md5($postcode . $huisnummer, false);
// ok: reversible-hash-of-personal-identifier
$key = wp_hash($bsn);
// ok: reversible-hash-of-personal-identifier
$key = md5($post_id . $locale);
// ok: reversible-hash-of-personal-identifier
$masked = substr($bsn, -4);
// ok: reversible-hash-of-personal-identifier
$url = 'https://www.gravatar.com/avatar/' . md5(strtolower(trim($email))) . '?s=64';
function profile_picture($user) {
    // ok: reversible-hash-of-personal-identifier
    $hash = md5(strtolower(trim($user->user_email)));
    return sprintf('https://secure.gravatar.com/avatar/%s?d=mp', $hash);
}
// ok: reversible-hash-of-personal-identifier
$key = md5($iphone_model . $locale);
// ok: reversible-hash-of-personal-identifier
$key = 'mail_' . md5($emailTemplate);
// ok: reversible-hash-of-personal-identifier
$key = md5($email_subject . $email_body);
// ok: reversible-hash-of-personal-identifier
$key = md5($this->microphone_id);
// ruleid: reversible-hash-of-personal-identifier
$key = md5($this->getEmail());
// ruleid: reversible-hash-of-personal-identifier
$key = sha1($telefoonnummer);
// ruleid: reversible-hash-of-personal-identifier
$key = sha1($user_telephone);
// ruleid: reversible-hash-of-personal-identifier
$key = md5($data['kvkNummer'] . $data['geboortedatum']);
// ruleid: reversible-hash-of-personal-identifier
$key = md5(strtolower($emailAddress));
// ruleid: reversible-hash-of-personal-identifier
$key = hash('md5', $customer->BSN);
