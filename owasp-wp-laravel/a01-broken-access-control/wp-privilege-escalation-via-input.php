<?php
function save() {
    // ruleid: wp-privilege-escalation-via-input
    update_option($_POST['option_name'], $_POST['option_value']);
    // ok: wp-privilege-escalation-via-input
    update_option('myplugin_' . sanitize_key($_POST['option_name']), $_POST['option_value']);
    // ruleid: wp-privilege-escalation-via-input
    update_user_meta(get_current_user_id(), $_POST['key'], $_POST['value']);
}
function sso() {
    $user = get_user_by('email', $_GET['email']);
    // ruleid: wp-privilege-escalation-via-input
    wp_set_auth_cookie($user->ID);
    // ok: wp-privilege-escalation-via-input
    wp_set_auth_cookie(get_current_user_id());
}
function settings() {
    // ruleid: wp-privilege-escalation-via-input
    update_option('default_role', sanitize_text_field($_POST['role']));
    // ok: wp-privilege-escalation-via-input
    update_option('myplugin_settings', $_POST['settings']);
    // ok: wp-privilege-escalation-via-input
    update_user_meta(get_current_user_id(), 'myplugin_newsletter', $_POST['newsletter']);
}
function register_member() {
    $user = new WP_User($user_id);
    // ruleid: wp-privilege-escalation-via-input
    $user->set_role($_POST['role']);
    // ok: wp-privilege-escalation-via-input
    $user->set_role('subscriber');
    wp_insert_user([
        'user_login' => $_POST['login'],
        // ruleid: wp-privilege-escalation-via-input
        'role' => $_POST['role'],
    ]);
    wp_insert_user([
        'user_login' => $_POST['login'],
        // ok: wp-privilege-escalation-via-input
        'role' => 'subscriber',
    ]);
}
class ImpersonateController {
    public function __invoke(Request $request) {
        // ruleid: wp-privilege-escalation-via-input
        Auth::loginUsingId($request->input('user_id'));
        // ruleid: wp-privilege-escalation-via-input
        auth()->login(User::findOrFail($request->route('user')));
    }
}
