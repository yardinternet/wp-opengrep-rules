<?php
// ruleid: diy-template-engine-without-escaping
$out = preg_replace_callback('/\{\{\s*(\w+)\s*\}\}/', function ($m) use ($b) { return $b[$m[1]] ?? ''; }, $tpl);
// ok: diy-template-engine-without-escaping
$out = preg_replace_callback('/\{\{\s*(\w+)\s*\}\}/', function ($m) use ($b) { return esc_html($b[$m[1]] ?? ''); }, $tpl);
// ruleid: diy-template-engine-without-escaping
$mail = preg_replace_callback("/{{\s*([a-z_]+)\s*}}/", [$this, 'replacePlaceholder'], $template);
// ruleid: diy-template-engine-without-escaping
$html = preg_replace_callback('/\{\{(.+?)\}\}/', fn ($m) => $vars[trim($m[1])] ?? '', $html);
// ok: diy-template-engine-without-escaping
$html = preg_replace_callback('/\{\{(.+?)\}\}/', fn ($m) => htmlspecialchars($vars[trim($m[1])] ?? '', ENT_QUOTES), $html);
// ok: diy-template-engine-without-escaping
$out = preg_replace_callback('/\[(\w+)\]/', function ($m) use ($b) { return $b[$m[1]] ?? ''; }, $tpl);
