<?php
// ruleid: weak-signature-algorithm
$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA1, ['type' => 'private']);
// ruleid: weak-signature-algorithm
openssl_sign($data, $sig, $pk, OPENSSL_ALGO_SHA1);
// ruleid: weak-signature-algorithm
$dsig->addReference($doc, XMLSecurityDSig::SHA1, ['http://www.w3.org/2000/09/xmldsig#enveloped-signature']);
// ruleid: weak-signature-algorithm
$ok = openssl_verify($data, $sig, $pub, OPENSSL_ALGO_MD5);
// ruleid: weak-signature-algorithm
$jwt = JWT::encode($payload, '', 'none');
// ruleid: weak-signature-algorithm
$header = ['typ' => 'JWT', 'alg' => 'none'];
// ruleid: weak-signature-algorithm
$settings['security']['signatureAlgorithm'] = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
// ok: weak-signature-algorithm
$key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
// ok: weak-signature-algorithm
openssl_sign($data, $sig, $pk, OPENSSL_ALGO_SHA256);
// ok: weak-signature-algorithm
$jwt = JWT::encode($payload, $key, 'RS256');
// ok: weak-signature-algorithm
$settings['security']['digestAlgorithm'] = 'http://www.w3.org/2001/04/xmlenc#sha256';
