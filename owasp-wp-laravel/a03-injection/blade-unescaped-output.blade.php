// ruleid: blade-unescaped-output
<div class="excerpt">{!! $post->getExcerpt() !!}</div>
// ok: blade-unescaped-output
<div class="excerpt">{!! wp_kses_post($post->getExcerpt()) !!}</div>
// ok: blade-unescaped-output
<div>{!! $slot !!}</div>
// ok: blade-unescaped-output
<li {!! $loop->last ? 'aria-current="page"' : '' !!}>
// ok: blade-unescaped-output
{!! do_blocks('<!-- wp:acf/opening-hours /-->') !!}
// ok: blade-unescaped-output
{!! apply_filters('the_content', get_the_content(null, false, $postId)) !!}
// ok: blade-unescaped-output
{!! '<' . '?xml version="1.0" encoding="' . get_option('blog_charset') . '"?' . '>' !!}
// ruleid: blade-unescaped-output
<h2>{!! $content['internal_information_title'] !!}</h2>
// ok: blade-unescaped-output
{{-- {!! $title !!}--}}
// ruleid: blade-unescaped-output
<div class="intro">{!! get_field('intro') !!}</div>
// ruleid: blade-unescaped-output
<p>{!! $block->attributes['text'] ?? '' !!}</p>
// ruleid: blade-unescaped-output
<div {!! $attributes['class'] !!}></div>
// ok: blade-unescaped-output
<h1>{{ $post->title }}</h1>
// ok: blade-unescaped-output
<span>{!! esc_html($label) !!}</span>
// ok: blade-unescaped-output
<span>{!! __('Lees <strong>meer</strong>', 'owc') !!}</span>
// ok: blade-unescaped-output
<div {!! get_block_wrapper_attributes(['class' => 'card']) !!}>{!! $innerBlocks !!}</div>
// ok: blade-unescaped-output
<div>{!! $content !!}</div>
// ok: blade-unescaped-output
{{--
  {!! $legacyMarkup !!}
--}}
