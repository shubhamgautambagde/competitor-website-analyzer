<?php
declare(strict_types=1);
// CLI cron: php scripts/cron.php  (suggested daily)
// Prunes rate limits, fails stale runs, and re-analyzes projects whose owner
// opted in (auto_reanalyze_days > 0). Email change-alerts are NOT connected,
// so no alerts are sent.
if (PHP_SAPI !== 'cli') { http_response_code(403); exit('CLI only'); }
require dirname(__DIR__) . '/app/lib.php';
$result = run_cron(db());
echo 'stale_runs_failed=' . $result['stale_runs_failed']
   . ' projects_reanalyzed=' . $result['projects_reanalyzed'] . PHP_EOL;
