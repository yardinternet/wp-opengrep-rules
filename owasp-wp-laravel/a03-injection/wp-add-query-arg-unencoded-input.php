<?php
function zaak() {
    $identification = sanitize_text_field(get_query_var('zaak_identification'));
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['identificatie' => $identification, 'rol__betrokkeneIdentificatie__natuurlijkPersoon__inpBsn' => $bsn], $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['identificatie' => rawurlencode($identification)], $base);
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg('zaaknummer', $_GET['zaaknummer'], $base);
    $filter = new ZakenFilter();
    // ruleid: wp-add-query-arg-unencoded-input
    $filter->add('identificatie', $this->decode(get_query_var('zaak_identification')));
    // ok: wp-add-query-arg-unencoded-input
    $filter->add('status', 'open');
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg('page', absint($_GET['page']), $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg('zaaknummer', rawurlencode($_GET['zaaknummer']), $base);
    $args = ['q' => $_GET['q'], 'type' => 'vacancy'];
    // ruleid: wp-add-query-arg-unencoded-input
    $url = add_query_arg($args, $base);
    // ok: wp-add-query-arg-unencoded-input
    $url = add_query_arg(['type' => 'vacancy', 'lang' => get_locale()], $base);
}
function search_link($attributes) {
    // ruleid: wp-add-query-arg-unencoded-input
    return add_query_arg('category', $attributes['category'], home_url('/zoeken/'));
}
class ZaakController {
    public function handle() {
        $identification = get_query_var('zaak_identification');
        $this->validateZaak($identification);
        $this->validateZaak(rawurlencode($identification));
    }
    private function validateZaak($zaakIdentification) {
        $filter = new ZakenFilter();
        // ruleid: wp-add-query-arg-unencoded-input
        $filter->add('identificatie', $zaakIdentification);
        $filter->byBsn(resolve('digid.current_user_bsn'));
    }
    private function zaaktypeUrls(array $attributes) {
        return array_map(fn ($zaaktype) => $zaaktype->url, $this->client->zaaktypen()->all());
    }
    public function block(array $attributes) {
        $filter = new ZakenFilter();
        foreach ($this->zaaktypeUrls($attributes) as $zaaktype) {
            // ok: wp-add-query-arg-unencoded-input
            $filter->add('zaaktype', $zaaktype);
        }
    }
}
