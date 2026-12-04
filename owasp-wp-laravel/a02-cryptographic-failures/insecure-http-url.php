<?php
// ruleid: insecure-http-url
$r = wp_remote_get('http://api.laposta.nl/v2/member');
// ruleid: insecure-http-url
define('UBEEO_API_URL', 'http://feeds.ubeeo.nl/api');
// ruleid: insecure-http-url
wp_enqueue_script('maps', 'http://maps.googleapis.com/maps/api/js', [], null);
// ok: insecure-http-url
$r = wp_remote_get('https://api.laposta.nl/v2/member');
// ruleid: insecure-http-url
$r = \wp_remote_post('http://api.vendor.nl/v1/subscribe', ['body' => $data]);
// ruleid: insecure-http-url
$res = Http::withToken($token)->get('http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$res = Http::get('http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$res = $this->client->post('http://api.vendor.nl/v1/cases', ['json' => $payload]);
// ruleid: insecure-http-url
curl_setopt($ch, CURLOPT_URL, 'http://api.vendor.nl/v1/cases');
// ruleid: insecure-http-url
$client = new Client(['base_uri' => 'http://api.vendor.nl/v1/']);
class Endpoints {
    // ruleid: insecure-http-url
    const API_BASE = 'http://api.vendor.nl';
}
// ok: insecure-http-url
$r = wp_remote_get('http://localhost:9200/_cluster/health');
// ok: insecure-http-url
$r = wp_remote_get('http://mysite.ddev.site/wp-json/wp/v2/posts');
// ok: insecure-http-url
const SVG_NS_URI = 'http://www.w3.org/2000/svg';
// ok: insecure-http-url
$r = wp_remote_get($scheme . '://api.vendor.nl/v1/member');
// ok: insecure-http-url
$link = 'http://api.vendor.nl/docs';
