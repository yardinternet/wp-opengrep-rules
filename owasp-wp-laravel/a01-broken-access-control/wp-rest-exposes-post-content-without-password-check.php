<?php
class ItemRepository {
    public function transform(WP_Post $post) {
        return [
            // ruleid: wp-rest-exposes-post-content-without-password-check
            'content' => apply_filters('the_content', $post->post_content),
        ];
    }
    public function image(WP_Post $attachment) {
        // ok: wp-rest-exposes-post-content-without-password-check
        return ['description' => $attachment->post_content];
    }
    public function transform2(WP_Post $post) {
        return [
            // ok: wp-rest-exposes-post-content-without-password-check
            'content' => post_password_required($post) ? '' : $post->post_content,
        ];
    }
    public function transform3(WP_Post $post) {
        if ($post->post_password !== '') {
            return ['content' => ''];
        }
        // ok: wp-rest-exposes-post-content-without-password-check
        return ['content' => $post->post_content];
    }
    public function import(WP_Post $post, array $data) {
        // ok: wp-rest-exposes-post-content-without-password-check
        $post->post_content = wp_kses_post($data['content']);
    }
}
class EventResource {
    public function toArray($item) {
        // ruleid: wp-rest-exposes-post-content-without-password-check
        return ['id' => $item->ID, 'body' => wpautop($item->post_content)];
    }
}
class TemplateRenderer {
    public function body(WP_Post $post) {
        // ok: wp-rest-exposes-post-content-without-password-check
        return apply_filters('the_content', $post->post_content);
    }
}
