<?php ?>
<!-- ruleid: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_attr($url); ?>">x</a>
<?php
// ruleid: wp-esc-attr-in-url-context
echo '<a href="' . esc_attr($link) . '">';
?>
<!-- ok: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_url($url); ?>" title="<?php echo esc_attr($t); ?>">x</a>
<!-- ruleid: wp-esc-attr-in-url-context -->
<img src="<?= esc_attr($logo) ?>" alt="">
<!-- ruleid: wp-esc-attr-in-url-context -->
<form action='<?php echo esc_html($action); ?>' method="post">
<?php
// ruleid: wp-esc-attr-in-url-context
$html = "<iframe src='" . esc_attr($embed) . "'></iframe>";
// ok: wp-esc-attr-in-url-context
echo '<a href="' . esc_url($link) . '" class="' . esc_attr($class) . '">';
?>
<!-- ok: wp-esc-attr-in-url-context -->
<div class="<?php echo esc_attr($class); ?>" data-id="<?php echo esc_attr($id); ?>"></div>
<!-- ok: wp-esc-attr-in-url-context -->
<a href="<?php echo esc_url(home_url('/')); ?>"><?php echo esc_html($label); ?></a>
