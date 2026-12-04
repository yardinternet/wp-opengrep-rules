<?php
// ruleid: hardcoded-credential-formats
$deepl = '0f3b9a12-4c5d-6e7f-8a9b-0c1d2e3f4a5b:fx';
// ruleid: hardcoded-credential-formats
$hook = 'https://contoso.webhook.office.com/webhookb2/abc-123@def/IncomingWebhook/xyz/123';
// ruleid: hardcoded-credential-formats
$es = 'https://elastic:Sup3rSecret@search.example.nl:9200';
// ruleid: hardcoded-credential-formats
$k = "-----BEGIN RSA PRIVATE KEY-----";
// ruleid: hardcoded-credential-formats
$aws = 'AKIAIOSFODNN7EXAMPLE';
// ruleid: hardcoded-credential-formats
$slack = 'xoxb-0000000000-EXAMPLEEXAMPLE';
// ruleid: hardcoded-credential-formats
$gh = 'ghp_EXAMPLE0EXAMPLE0EXAMPLE0EXAMPLE0EXAM';
// ruleid: hardcoded-credential-formats
$stripe = 'sk_live_EXAMPLE0EXAMPLE0EXAMPLE0';
// ruleid: hardcoded-credential-formats
$maps = 'AIzaEXAMPLE0EXAMPLE0EXAMPLE0EXAMPLE0EXA';
// ruleid: hardcoded-credential-formats
$flow = 'https://prod-01.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sig=EXAMPLE0EXAMPLE0EXAMPLE0';
// ruleid: hardcoded-credential-formats
$slackHook = 'https://hooks.slack.com/services/T00000000/B00000000/EXAMPLEEXAMPLEEXAMPLE';
// ok: hardcoded-credential-formats
$es = 'https://' . $user . ':' . $pass . '@' . $host;
// ok: hardcoded-credential-formats
$pub = "-----BEGIN PUBLIC KEY-----";
// ok: hardcoded-credential-formats
$es = sprintf('https://%s:%s@%s', $user, $pass, $host);
// ok: hardcoded-credential-formats
$dev = 'http://elastic:changeme@localhost:9200';
// ok: hardcoded-credential-formats
$mail = 'https://www.example.nl/contact@info';
// ok: hardcoded-credential-formats
EP_HOST=[https://user:password@your.elastic.host.xyz]
// ok: hardcoded-credential-formats
An url looks like this: `https://username:password@your.elastic.host.xyz`
