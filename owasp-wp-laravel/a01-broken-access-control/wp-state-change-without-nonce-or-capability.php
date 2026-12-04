<?php
class Settings {
    public function save() {
        // ruleid: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', sanitize_text_field($_POST['value']));
    }
    public function dismiss() {
        $key = $_POST['notice'];
        // ruleid: wp-state-change-without-nonce-or-capability
        update_user_meta(get_current_user_id(), 'dismissed', $key);
    }
    public function save_namespaced() {
        // ruleid: wp-state-change-without-nonce-or-capability
        \update_option('yard_blocks', $_POST['value']);
    }
    public function save_checked() {
        check_ajax_referer('save');
        if (! current_user_can('manage_options')) { wp_die(); }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', sanitize_text_field($_POST['value']));
    }
    public function save_custom_check() {
        if (! $this->verify_request_nonce()) { return; }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('x', $_POST['value']);
    }
    public function vote() {
        global $wpdb;
        // ruleid: wp-state-change-without-nonce-or-capability
        $wpdb->update($wpdb->prefix . 'votes', ['score' => $_REQUEST['score']], ['id' => 1]);
    }
    public function resend() {
        $entry = GFAPI::get_entry(rgget('entry_id'));
        // ruleid: wp-state-change-without-nonce-or-capability
        GFAPI::send_notifications(GFAPI::get_form($entry['form_id']), $entry);
    }
    public function contact() {
        // ruleid: wp-state-change-without-nonce-or-capability
        wp_mail(get_option('admin_email'), 'Contact', $_POST['message']);
    }
    public function save_cap_only() {
        if (! current_user_can('manage_options')) { wp_die(); }
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
    }
    public function save_static_check() {
        Security::authorizeRequest('save');
        // ok: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
    }
    public function save_creates_nonce_only() {
        $nonce = wp_create_nonce('save');
        // ruleid: wp-state-change-without-nonce-or-capability
        update_option('yard_blocks', $_POST['value']);
        wp_nonce_field('save');
    }
    public function reset() {
        // ok: wp-state-change-without-nonce-or-capability
        delete_option('yard_blocks_cache');
    }
}
