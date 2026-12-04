<?php
$settings = GPDFAPI::get_pdf($form_id, $pdf_id);
// ruleid: gravity-pdf-public-access-enabled
$settings['public_access'] = 'Yes';
GPDFAPI::update_pdf($form_id, $pdf_id, $settings);
// ruleid: gravity-pdf-public-access-enabled
$settings['public_access'] = 'enable' === $access ? 'Yes' : '';
// ruleid: gravity-pdf-public-access-enabled
GPDFAPI::update_pdf($form_id, $pdf_id, array_merge($settings, ['public_access' => 'Yes']));
// ok: gravity-pdf-public-access-enabled
$settings['public_access'] = 'No';
// ok: gravity-pdf-public-access-enabled
$pdf = GPDFAPI::create_pdf($entry_id, $pdf_id);
