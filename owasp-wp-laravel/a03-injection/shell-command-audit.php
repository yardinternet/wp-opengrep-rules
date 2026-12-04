<?php
// ruleid: shell-command-audit
shell_exec("wp elasticpress sync --include=$id > /dev/null 2>&1 &");
// ok: shell-command-audit
shell_exec('wp cache flush');
// ruleid: shell-command-audit
exec('convert ' . $path . ' -resize 800x ' . $target, $output, $code);
// ruleid: shell-command-audit
$h = popen($cmd, 'r');
// ruleid: shell-command-audit
\passthru("zip -r $archive .");
// ok: shell-command-audit
system("git rev-parse --short HEAD");
// ok: shell-command-audit
$pdo->exec($sql);
// ok: shell-command-audit
$result = curl_exec($ch);
// ok: shell-command-audit
$proc = proc_open(['convert', $path, $target], $spec, $pipes);
