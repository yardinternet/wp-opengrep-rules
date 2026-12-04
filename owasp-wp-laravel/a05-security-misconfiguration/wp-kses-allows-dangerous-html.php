<?php
add_filter('wp_kses_allowed_html', function ($tags) {
    // ruleid: wp-kses-allows-dangerous-html
    $tags['iframe'] = ['src' => true, 'style' => true, 'allowfullscreen' => true];
    return $tags;
});
// ruleid: wp-kses-allows-dangerous-html
$allowed_html['a']['onclick'] = true;
$allowed = [
    'p' => ['class' => true],
    // ruleid: wp-kses-allows-dangerous-html
    'script' => ['src' => true],
];
echo wp_kses($embed, [
    // ruleid: wp-kses-allows-dangerous-html
    'iframe' => ['src' => true, 'width' => true, 'height' => true],
]);
// ok: wp-kses-allows-dangerous-html
$allowed_tags['p'] = ['class' => true];
// ok: wp-kses-allows-dangerous-html
echo wp_kses($html, ['a' => ['href' => true, 'title' => true], 'strong' => []]);
// ok: wp-kses-allows-dangerous-html
$assets = ['script' => 'build/index.js', 'style' => 'build/style.css'];
