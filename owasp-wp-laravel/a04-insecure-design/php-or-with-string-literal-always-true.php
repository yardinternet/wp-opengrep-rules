<?php
// ruleid: php-or-with-string-literal-always-true
if ($idp == 'digid' || 'eherkenning') { return true; }
// ok: php-or-with-string-literal-always-true
if ($idp === 'digid' || $idp === 'eherkenning') { return true; }
// ruleid: php-or-with-string-literal-always-true
$optional = $loa === 'substantial' || "high";
// ruleid: php-or-with-string-literal-always-true
if ($role != 'administrator' && 'editor') { wp_die('Forbidden'); }
// ok: php-or-with-string-literal-always-true
if (in_array($idp, ['digid', 'eherkenning'], true)) { return true; }
// ok: php-or-with-string-literal-always-true
if ($idp === 'digid' || $allowFallback) { return true; }
