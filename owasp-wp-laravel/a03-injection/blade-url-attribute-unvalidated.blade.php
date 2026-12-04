// ruleid: blade-url-attribute-unvalidated
<a href="{{ $attributes['url'] }}">Route</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ esc_url($attributes['url']) }}">Route</a>
// ok: blade-url-attribute-unvalidated
<img src="{{ $image['url'] }}" alt="">
// ok: blade-url-attribute-unvalidated
<a href="{{ $postData->parent()->url() }}">Parent</a>
// ok: blade-url-attribute-unvalidated
<atom:link href="{{ @home_url(config('owc.rss.route')) }}" rel="self"/>
// ruleid: blade-url-attribute-unvalidated
<iframe class="player" data-src="{{ $embedUrl }}" title="Video"></iframe>
// ok: blade-url-attribute-unvalidated
{{-- <a class="card-link" href="{{ $url }}">--}}
// ruleid: blade-url-attribute-unvalidated
<form method="post" action="{{ $block['formAction'] }}">
// ruleid: blade-url-attribute-unvalidated
<button formaction='{{ $vacancy->applyUrl }}'>Solliciteer</button>
// ruleid: blade-url-attribute-unvalidated
<iframe src="{{ $attributes['embed'] }}" loading="lazy"></iframe>
// ok: blade-url-attribute-unvalidated
<a href="{{ route('vacancies.show', $vacancy) }}">Bekijk</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ $permalink }}">Lees verder</a>
// ok: blade-url-attribute-unvalidated
<a href="{{ get_permalink($post) }}">{{ $post->post_title }}</a>
// ok: blade-url-attribute-unvalidated
<a href="#{{ $anchorId }}">Naar sectie</a>
// ok: blade-url-attribute-unvalidated
<a href="/vacatures/{{ $vacancy->slug }}">Bekijk</a>
// ok: blade-url-attribute-unvalidated
<video src="{{ $video['url'] }}" controls></video>
