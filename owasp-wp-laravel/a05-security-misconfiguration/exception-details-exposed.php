<?php
try {
    $client->send($request);
} catch (\Exception $e) {
    // ruleid: exception-details-exposed
    wp_send_json_error(['message' => $e->getMessage()]);
}
try {
    $zaak = $this->zgw->createZaak($data);
} catch (\Throwable $e) {
    // ruleid: exception-details-exposed
    return new WP_Error('zaak_failed', $e->getMessage(), ['status' => 500]);
}
try {
    $this->sync();
} catch (\Exception $e) {
    // ruleid: exception-details-exposed
    wp_die('Import failed: ' . $e->getTraceAsString());
}
try {
    $result = Http::post($endpoint, $payload)->throw();
} catch (RequestException $e) {
    // ruleid: exception-details-exposed
    return response()->json(['error' => $e->getMessage()], 502);
}
try {
    $client->send($request);
} catch (\Exception $e) {
    error_log($e->getMessage());
    // ok: exception-details-exposed
    wp_send_json_error(['message' => __('Something went wrong', 'x')]);
}
try {
    $client->send($request);
} catch (\Exception $e) {
    // ok: exception-details-exposed
    wp_send_json_error(['code' => $e->getCode()], 500);
}
function retry() {
    if (! current_user_can('edit_transactions')) { wp_die(); }
    try { run(); } catch (\Exception $e) {
        // ok: exception-details-exposed
        wp_send_json_error(['message' => $e->getMessage()]);
    }
}
