<?php
// ruleid: third-party-script-without-integrity
wp_enqueue_script('leaflet', 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('gmaps', 'https://maps.googleapis.com/maps/api/js?key=' . $key, [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('app', plugins_url('dist/app.js', __FILE__), [], '1.0', true);
// ruleid: third-party-script-without-integrity
wp_register_script('swiper', '//cdn.jsdelivr.net/npm/swiper@11/swiper-bundle.min.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('recaptcha', 'https://www.google.com/recaptcha/api.js?render=' . $siteKey, [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_script('dev', 'http://localhost:5173/resources/js/app.js', [], null, true);
// ok: third-party-script-without-integrity
wp_enqueue_style('leaflet', 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css');
// ruleid: third-party-script-without-integrity
echo "<script src=\"https://cdn.example.com/widget.js\"></script>";
?>
<!-- ruleid: third-party-script-without-integrity -->
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<!-- ok: third-party-script-without-integrity -->
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js" integrity="sha256-abc" crossorigin=""></script>
