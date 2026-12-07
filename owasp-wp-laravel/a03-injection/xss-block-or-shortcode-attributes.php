<?php
function render_block_personal_data($attributes, $content) {
    $tag = $attributes['htmlElement'] ?? 'p';
    // ruleid: xss-block-or-shortcode-attributes
    return '<' . $tag . ' class="label">' . $attributes['label'] . '</' . $tag . '>';
}
function button_shortcode($atts) {
    $a = shortcode_atts(['label' => 'Apply', 'url' => '#'], $atts);
    // ruleid: xss-block-or-shortcode-attributes
    echo sprintf('<a href="%s">%s</a>', $a['url'], $a['label']);
    // ok: xss-block-or-shortcode-attributes
    echo sprintf('<a href="%s">%s</a>', esc_url($a['url']), esc_html($a['label']));
}
function align($attributes) {
    // ok: xss-block-or-shortcode-attributes
    return $attributes['align'] ?? 'none';
}
function render_card($attributes, $content, $block) {
    $html = '<div class="card">';
    $html .= '<h3>' . $block->attributes['title'] . '</h3>';
    $html .= '</div>';
    // ruleid: xss-block-or-shortcode-attributes
    return $html;
}
function render_heading($attributes) {
    $level = in_array($attributes['level'], ['h2', 'h3', 'h4'], true) ? $attributes['level'] : 'h2';
    $tag = Render::headingTag($attributes['tag'] ?? null);
    // ok: xss-block-or-shortcode-attributes
    printf('<%1$s class="%2$s">%3$s</%1$s>', $level, esc_attr($attributes['className'] ?? ''), esc_html($attributes['text']));
    // ok: xss-block-or-shortcode-attributes
    echo '<' . $tag . ' data-columns="' . absint($attributes['columns']) . '"></' . $tag . '>';
    // ruleid: xss-block-or-shortcode-attributes
    print('<p class="' . $attributes['className'] . '">');
}
function wrapper($attributes, $content) {
    // ok: xss-block-or-shortcode-attributes
    return '<div ' . get_block_wrapper_attributes() . '>' . $content . '</div>';
}
function render_teaser($attributes) {
    return teaser_title($attributes['title']) . teaser_label($attributes['label']);
}
function teaser_title($title) {
    // ruleid: xss-block-or-shortcode-attributes
    return '<h3>' . $title . '</h3>';
}
function teaser_label($label) {
    // ok: xss-block-or-shortcode-attributes
    return '<span>' . esc_html($label) . '</span>';
}
