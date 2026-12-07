<?php ?>
<!-- ruleid: php-unescaped-echo-of-variable -->
<input type="text" name="price" value="<?php echo $price; ?>">
<!-- ruleid: php-unescaped-echo-of-variable -->
<td><?= $document->bestandsnaam ?></td>
<!-- ok: php-unescaped-echo-of-variable -->
<td><?php echo esc_html($document->bestandsnaam); ?></td>
<!-- ok: php-unescaped-echo-of-variable -->
<?php echo $html; ?>
<?php $id = esc_attr($attributes['id'] ?? ''); $tag = $ordered ? 'ol' : 'ul'; ?>
<!-- ok: php-unescaped-echo-of-variable -->
<<?php echo $tag; ?> id="<?php echo $id; ?>">
<?php $heading = Render::headingTag($attributes['headingLevel'] ?? null); ?>
<!-- ok: php-unescaped-echo-of-variable -->
<opensearch:totalResults><?php echo (int) $this->total; ?></opensearch:totalResults>
<?php $key = get_option('k') ? esc_attr(get_option('k')) : esc_attr(env('K')); $redirect = urlencode($_SERVER['REQUEST_URI']); $fieldId = 'new_owner'; ?>
<!-- ok: php-unescaped-echo-of-variable -->
<input value="<?php echo $key; ?>">
<!-- ok: php-unescaped-echo-of-variable -->
<input name="_wp_http_referer" value="<?php echo $redirect; ?>">
<!-- ok: php-unescaped-echo-of-variable -->
<label for="<?php echo $fieldId; ?>">
<?php $title = get_the_title(); ?>
<!-- ruleid: php-unescaped-echo-of-variable -->
<h1><?php echo $title; ?></h1>
<!-- ok: php-unescaped-echo-of-variable -->
</<?php echo $heading; ?>>
<!-- ruleid: php-unescaped-echo-of-variable -->
<li><?php echo $item['title']; ?></li>
<!-- ruleid: php-unescaped-echo-of-variable -->
<span><?php print $this->label; ?></span>
<!-- ruleid: php-unescaped-echo-of-variable -->
<p><?php echo $vacancy->getLocation(); ?></p>
<?php $count = absint($_GET['n'] ?? 0); ?>
<!-- ok: php-unescaped-echo-of-variable -->
<span class="count"><?php echo $count; ?></span>
<!-- ok: php-unescaped-echo-of-variable -->
<?php // ruleid: php-unescaped-echo-of-variable
echo $post->post_content; ?>
<div><?php echo $block_content; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<a href="<?php echo esc_url($item['url']); ?>"><?php echo esc_html($item['label']); ?></a>
<!-- ok: php-unescaped-echo-of-variable -->
<p><?php echo 'Geen resultaten'; ?></p>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $this->html; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $block->output; ?></div>
<!-- ok: php-unescaped-echo-of-variable -->
<div><?php echo $this->view->renderedHtml; ?></div>
<!-- ruleid: php-unescaped-echo-of-variable -->
<div><?php echo $this->html->title; ?></div>
