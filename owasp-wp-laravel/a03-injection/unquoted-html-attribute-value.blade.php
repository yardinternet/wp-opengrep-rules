// ruleid: unquoted-html-attribute-value
<div id={{ $carouselId }} class="carousel"></div>
// ok: unquoted-html-attribute-value
<div id="{{ $carouselId }}" class="carousel"></div>
// ok: unquoted-html-attribute-value
<li data-slide-to={{ $index }} class={{ $index === 0 ? 'active' : '' }}>
// ruleid: unquoted-html-attribute-value
<a href={{$blockAttr['url']}} target="_blank">
// ruleid: unquoted-html-attribute-value
<input type="text" name="q" value=<?= $query ?>>
// ruleid: unquoted-html-attribute-value
<div data-options={!! $options !!}></div>
// ruleid: unquoted-html-attribute-value
<span class=<?php echo $class; ?>></span>
// ok: unquoted-html-attribute-value
<input type="text" name="q" value="<?= esc_attr($query) ?>">
// ok: unquoted-html-attribute-value
<li data-index={{ $loop->iteration }}>
// ok: unquoted-html-attribute-value
<div class='{{ $class }}'>{{ $label }}</div>
// ok: unquoted-html-attribute-value
<p>Total={{ $total }}</p>
