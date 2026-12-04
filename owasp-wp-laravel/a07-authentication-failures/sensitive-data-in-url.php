<?php
// ruleid: sensitive-data-in-url
$url = add_query_arg(['ats_token' => $token, 'user' => $id], home_url());
// ruleid: sensitive-data-in-url
$feed = 'https://feeds.example.nl/vacancies?api_key=' . $key;
// ok: sensitive-data-in-url
$url = add_query_arg(['paged' => 2], home_url());
// ruleid: sensitive-data-in-url
$redirect = add_query_arg('access_token', $accessToken, $returnUrl);
// ruleid: sensitive-data-in-url
$link = home_url('/aanvraag/?bsn=' . $bsn);
// ok: sensitive-data-in-url
$link = add_query_arg('step', 'confirm', get_permalink());
// ok: sensitive-data-in-url
$doc = 'https://developer.example.org/auth?token=YOUR_TOKEN';
