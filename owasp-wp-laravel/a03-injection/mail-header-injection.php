<?php
// ruleid: mail-header-injection
wp_mail($to, 'Bedankt', $body, ['Reply-To: ' . $_POST['email']]);
// ok: mail-header-injection
wp_mail($to, 'Bedankt', $body, ['Reply-To: ' . sanitize_email($_POST['email'])]);
$name = $_POST['name'];
// ruleid: mail-header-injection
mail($to, 'Contact', $message, "From: $name <noreply@example.org>");
// ruleid: mail-header-injection
mail($to, 'Contact', $message, 'From: noreply@example.org', '-f' . $_POST['email']);
// ok: mail-header-injection
mail($to, 'Contact', $message, 'From: ' . sanitize_text_field($name) . ' <noreply@example.org>');
// ok: mail-header-injection
wp_mail($_POST['email'], 'Bevestiging', 'Bedankt ' . $_POST['name'], ['Content-Type: text/html; charset=UTF-8']);
class ContactController {
    public function send(Request $request, PHPMailer $mailer) {
        // ruleid: mail-header-injection
        $mailer->addCustomHeader('X-Reference: ' . $request->input('ref'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', $request->input('message'), 'Reply-To: ' . $request->input('email'));
        // ok: mail-header-injection
        $mailer->addCustomHeader('X-Reference', (int) $request->input('ref'));
        $reply = is_email($request->input('email')) ? $request->input('email') : '';
        // ok: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . $reply);
        $from = $_POST['from'];
        // ok: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (filter_var($from, FILTER_VALIDATE_EMAIL) ? $from : 'noreply@example.org'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (filter_var($from, FILTER_DEFAULT) ? $from : 'noreply@example.org'));
        // ruleid: mail-header-injection
        wp_mail($this->to, 'Contact', 'x', 'Reply-To: ' . (is_email($other) ? $from : ''));
    }
}
class Contact {
    public function submit() {
        $this->notify($_POST['email']);
        $this->notify(sanitize_email($_POST['email']));
    }
    private function notify($from) {
        // ruleid: mail-header-injection
        wp_mail(get_option('admin_email'), 'Contact', 'Hi', ['Reply-To: ' . $from]);
    }
}
