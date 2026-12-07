<?php
function filter_feed($value) {
    // ruleid: strip-tags-allowlist-keeps-attributes
    return strip_tags($value, '<br><p><em><strong>');
}
// ok: strip-tags-allowlist-keeps-attributes
$plain = strip_tags($value);
// ok: strip-tags-allowlist-keeps-attributes
$safe = wp_kses(strip_tags($value, '<p><a>'), ['p' => [], 'a' => ['href' => []]]);
// ruleid: strip-tags-allowlist-keeps-attributes
$excerpt = strip_tags($item->get_description(), ['p', 'a', 'br']);
// ruleid: strip-tags-allowlist-keeps-attributes
echo '<div class="intro">' . strip_tags($_POST['intro'], $allowed_tags) . '</div>';
// ok: strip-tags-allowlist-keeps-attributes
$plain = strip_tags($value, '');
// ok: strip-tags-allowlist-keeps-attributes
echo esc_html(strip_tags($value, '<b>'));
// ok: strip-tags-allowlist-keeps-attributes
$body = wp_kses_post(strip_tags($feed_item, '<p><ul><li>'));
// ok: strip-tags-allowlist-keeps-attributes
$plain = wp_strip_all_tags($value);
