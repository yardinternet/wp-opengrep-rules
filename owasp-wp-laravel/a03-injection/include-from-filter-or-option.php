<?php
$template = apply_filters('owc_vacancy_template', $default);
// ruleid: include-from-filter-or-option
include $template;
// ok: include-from-filter-or-option
include __DIR__ . '/views/list.php';
foreach (glob(__DIR__ . '/config/*.php') as $file) {
    // ok: include-from-filter-or-option
    $values = apply_filters('plugin/config/' . basename($file), include($file));
}
$layout = get_option('owc_layout_file');
// ruleid: include-from-filter-or-option
require_once $layout;
// ruleid: include-from-filter-or-option
include_once get_post_meta($post->ID, '_template_path', true);
// ruleid: include-from-filter-or-option
require plugin_dir_path(__FILE__) . 'views/' . get_theme_mod('card_style') . '.php';
// ok: include-from-filter-or-option
require plugin_dir_path(__FILE__) . 'views/' . basename(get_theme_mod('card_style')) . '.php';
// ok: include-from-filter-or-option
include locate_template(apply_filters('owc_card_template', 'card.php'));
$resolved = apply_filters('template_include', get_page_template());
// ok: include-from-filter-or-option
include $resolved;
// ok: include-from-filter-or-option
require_once __DIR__ . '/vendor/autoload.php';
class Views {
    private function load($file) {
        // ruleid: include-from-filter-or-option
        include $file;
    }
    public function render() {
        $this->load(get_option('myplugin_template'));
        $this->load(__DIR__ . '/views/default.php');
    }
}
