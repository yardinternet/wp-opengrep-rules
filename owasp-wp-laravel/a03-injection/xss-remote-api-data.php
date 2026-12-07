<?php
function show_zaak($url) {
    $zaak = json_decode(wp_remote_retrieve_body(wp_remote_get($url)));
    // ruleid: xss-remote-api-data
    echo '<h2>' . $zaak->omschrijving . '</h2>';
    // ok: xss-remote-api-data
    echo '<h2>' . esc_html($zaak->omschrijving) . '</h2>';
    // ok: xss-remote-api-data
    echo '<div class="toelichting">' . wp_kses_post($zaak->toelichting) . '</div>';
    // ok: xss-remote-api-data
    echo '<span>' . count($zaak->documenten) . '</span>';
}
class AgendaBlock {
    public function render() {
        $response = Http::get($this->endpoint);
        $items = $response->json();
        $out = '<ul>';
        foreach ($items as $item) {
            $out .= '<li>' . $item['title'] . '</li>';
        }
        // ruleid: xss-remote-api-data
        return $out . '</ul>';
    }
    public function legacy($ch) {
        $body = curl_exec($ch);
        // ruleid: xss-remote-api-data
        printf('<div class="feed">%s</div>', $body);
    }
    public function local() {
        $title = get_option('agenda_title');
        // ok: xss-remote-api-data
        echo '<h2>' . $title . '</h2>';
    }
}
class ApiClient {
    public function fetch($url) {
        $result = json_decode(wp_remote_retrieve_body(wp_remote_get($url)), true);
        // ok: xss-remote-api-data
        return $result;
    }
    private function parseHeaders($raw) {
        $result = [];
        foreach (explode("\n", $raw) as $line) {
            $result[] = trim($line);
        }
        // ok: xss-remote-api-data
        return $result;
    }
    public function headers($ch) {
        return $this->parseHeaders(curl_exec($ch));
    }
    public function renderTitle($url) {
        $this->title($this->fetch($url));
    }
    private function title($item) {
        // ruleid: xss-remote-api-data
        echo '<h2>' . $item['title'] . '</h2>';
    }
}
