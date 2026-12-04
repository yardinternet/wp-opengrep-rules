// ruleid: blade-unescaped-in-script
<script>
  var mapOptions = {!! $mapOptions !!};
</script>
// ok: blade-unescaped-in-script
<script>var mapOptions = @json($mapOptions);</script>
// ok: blade-unescaped-in-script
<script type="application/json">{!! wp_json_encode($markers, JSON_HEX_TAG | JSON_UNESCAPED_UNICODE) !!}</script>
// ruleid: blade-unescaped-in-script
<script type="application/ld+json">{!! json_encode($schema) !!}</script>
// ruleid: blade-unescaped-in-script
<script data-config="map">
  window.owcConfig = { endpoint: '{{ $endpoint }}', title: '{!! $block->attributes['title'] !!}' };
</script>
// ok: blade-unescaped-in-script
<script>window.owcEndpoint = '{{ $endpoint }}';</script>
// ok: blade-unescaped-in-script
<script src="{{ asset('js/map.js') }}"></script>
<div class="map-legend">{!! $legend !!}</div>
// ok: blade-unescaped-in-script
<noscript>{!! $fallback !!}</noscript>
