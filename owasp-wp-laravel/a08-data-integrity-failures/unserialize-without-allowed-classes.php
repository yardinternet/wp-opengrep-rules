<?php
// ruleid: unserialize-without-allowed-classes
$v = unserialize($meta['regicare_data'][0]);
// ok: unserialize-without-allowed-classes
$v = unserialize($raw, ['allowed_classes' => false]);
// ruleid: unserialize-without-allowed-classes
$rows = \unserialize($row->meta_value);
// ok: unserialize-without-allowed-classes
$v = unserialize($raw, ['allowed_classes' => [DateTimeImmutable::class]]);
// ok: unserialize-without-allowed-classes
$defaults = unserialize('a:0:{}');
// ok: unserialize-without-allowed-classes
$v = maybe_unserialize($row->meta_value);
