<?php
declare(strict_types=1);
/* Run: php tests/run_tests.php   (uses a throwaway SQLite DB, deleted after) */
$tmp = sys_get_temp_dir() . '/analyzer_test_' . bin2hex(random_bytes(4)) . '.sqlite';
putenv('APP_DB_PATH=' . $tmp);
require dirname(__DIR__) . '/app/lib.php';

$pass = 0; $fail = 0;
function ok(bool $cond, string $name): void {
    global $pass, $fail;
    if ($cond) { $pass++; echo "PASS  $name\n"; } else { $fail++; echo "FAIL  $name\n"; }
}
function throws(callable $fn, string $name): void {
    try { $fn(); ok(false, $name . ' (no exception)'); }
    catch (AnalyzerException) { ok(true, $name); }
}

/* --- URL normalisation --- */
ok(normalize_url('example.com') === 'https://example.com/', 'bare domain gets https');
ok(normalize_url('http://Example.COM/path?q=1#frag') === 'http://example.com/path?q=1', 'host lowercased, fragment dropped');
ok(normalize_url('ftp://example.com/') === null, 'non-http scheme rejected');
ok(normalize_url('https://user:pass@example.com/') === null, 'URL credentials rejected');
ok(normalize_url('https://example.com:8080/') === null, 'non-standard port rejected');
ok(normalize_url('https://localhost/admin') === null, 'localhost rejected');
ok(normalize_url('https://intranet.local/') === null, '.local rejected');
ok(normalize_url('javascript:alert(1)') === null, 'javascript: rejected');
ok(normalize_url('https://127.0.0.1/') === 'https://127.0.0.1/', 'IP literal parses (blocked at SSRF layer)');

/* --- SSRF IP blocking --- */
foreach (['127.0.0.1','10.0.0.5','172.16.1.1','192.168.1.1','169.254.169.254','100.64.1.1',
          '0.0.0.0','224.0.0.1','::1','fe80::1','fd00::1','::ffff:127.0.0.1','2001:db8::1'] as $ip) {
    ok(is_blocked_ip($ip), "blocked IP $ip");
}
ok(!is_blocked_ip('8.8.8.8'), 'public IPv4 allowed');
ok(!is_blocked_ip('2606:4700:4700::1111'), 'public IPv6 allowed');
ok(is_blocked_ip('not-an-ip'), 'non-IP blocked');

/* --- SSRF validation with injected resolver (no real DNS) --- */
$v = validate_public_url('https://good.example/', fn($h) => ['93.184.216.34']);
ok($v['ok'], 'public-resolving host passes SSRF validation');
$v = validate_public_url('https://evil.example/', fn($h) => ['93.184.216.34','10.0.0.1']);
ok(!$v['ok'], 'host with ANY private IP blocked (mixed DNS)');
$v = validate_public_url('https://metadata.example/', fn($h) => ['169.254.169.254']);
ok(!$v['ok'], 'cloud metadata IP blocked');
$v = validate_public_url('https://gone.example/', fn($h) => []);
ok(!$v['ok'], 'unresolvable host is honest error');
$v = validate_public_url('https://127.0.0.1/admin');
ok(!$v['ok'], 'loopback literal blocked end-to-end');

/* --- Relative URL resolution --- */
ok(resolve_relative_url('https://a.com/dir/page','other') === 'https://a.com/dir/other', 'relative path resolved');
ok(resolve_relative_url('https://a.com/dir/page','/root') === 'https://a.com/root', 'root path resolved');
ok(resolve_relative_url('https://a.com/dir/page','../up') === 'https://a.com/up', 'dot-dot collapsed');
ok(resolve_relative_url('https://a.com/','//b.com/x') === 'https://b.com/x', 'protocol-relative resolved');
ok(resolve_relative_url('https://a.com/','mailto:x@y.com') === null, 'mailto skipped');
ok(resolve_relative_url('https://a.com/','#section') === null, 'fragment-only skipped');

/* --- HTML analysis --- */
$html = '<!DOCTYPE html><html lang="en"><head><title>Best Widgets in Town | Acme</title>'
    . '<meta name="description" content="Acme makes the best widgets for homes and offices, delivered fast across India.">'
    . '<meta name="viewport" content="width=device-width, initial-scale=1">'
    . '<link rel="canonical" href="https://acme.example/widgets">'
    . '<link rel="stylesheet" href="/style.css">'
    . '<script src="/app.js"></script><script src="https://www.googletagmanager.com/gtm.js"></script>'
    . '<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme"}</script>'
    . '<script type="application/ld+json">{"@graph":[{"@type":"FAQPage"}]}</script>'
    . '</head><body><h1>Best Widgets</h1><h2>Why Acme</h2><h2>Pricing</h2><h3>Details</h3>'
    . '<p>' . str_repeat('quality widgets delivered quickly ', 40) . '</p>'
    . '<a href="/about">About</a><a href="https://acme.example/contact">Contact</a>'
    . '<a href="https://other.example/review">Review</a><a href="mailto:hi@acme.example">Mail</a>'
    . '<img src="/a.jpg" alt="Red widget"><img src="/b.jpg"><img src="/c.jpg" alt="">'
    . '<link href="/wp-content/themes/x/style.css"></body></html>';
$m = analyze_html($html, 'https://acme.example/widgets', ['server'=>'nginx','cf-ray'=>'abc']);
ok($m['title'] === 'Best Widgets in Town | Acme', 'title extracted');
ok(str_contains($m['meta_description'],'best widgets'), 'meta description extracted');
ok($m['canonical'] === 'https://acme.example/widgets', 'canonical extracted');
ok($m['lang'] === 'en' && $m['viewport'] !== '', 'lang + viewport extracted');
ok($m['h1_count'] === 1 && $m['h2_count'] === 2 && $m['h3_count'] === 1, 'heading counts');
ok($m['headings'][0]['text'] === 'Best Widgets', 'heading text captured');
ok($m['word_count'] > 150, 'visible word count excludes scripts');
ok($m['internal_links'] === 2 && $m['external_links'] === 1, 'internal/external links classified');
ok($m['images_total'] === 3 && $m['images_alt'] === 1, 'image alt coverage counted');
ok($m['scripts'] === 2 && $m['stylesheets'] === 1, 'scripts/stylesheets counted');
ok($m['schema_types'] === ['FAQPage','Organization'], 'schema types from JSON-LD incl @graph');
$techNames = array_column($m['tech_hints'],'name');
ok(in_array('Nginx',$techNames,true) && in_array('Cloudflare',$techNames,true)
   && in_array('WordPress',$techNames,true) && in_array('Google Tag Manager',$techNames,true),
   'tech hints from headers + HTML markers');
ok(array_filter($m['tech_hints'], fn($t) => ($t['evidence'] ?? '') !== '') === $m['tech_hints'],
   'every tech hint carries evidence');

/* --- Scorecard (explainable, identical definitions) --- */
$scored = score_metrics($m);
ok($scored['score'] > 70 && $scored['score'] <= 100, 'good page scores high (' . $scored['score'] . ')');
ok(array_sum(array_column($scored['breakdown'],'max')) === 100, 'scorecard maxima sum to 100');
ok(array_sum(array_column($scored['breakdown'],'points')) === $scored['score'], 'breakdown sums to score');
$empty = analyze_html('<html><body><p>hi</p></body></html>', 'http://bare.example/');
$emptyScore = score_metrics($empty);
ok($emptyScore['score'] < 20, 'bare page scores low (' . $emptyScore['score'] . ')');
ok(count(findings_for($empty)) >= 5, 'findings generated for bare page');

/* --- Keyword CSV + gap --- */
$rows = parse_keyword_csv("keyword,volume,position\nBest Widgets,1200,3\ncheap widgets,,\nbest widgets,9,9\n\nsolo term");
ok(count($rows) === 3, 'CSV header/dupes/blanks handled');
ok($rows[0]['keyword'] === 'best widgets' && $rows[0]['volume_note'] === '1200', 'CSV columns parsed');
$gap = keyword_gap(['best widgets','our unique'], [
    'Rival A' => ['best widgets','widget reviews','widget repair'],
    'Rival B' => ['widget reviews','cheap widgets'],
]);
ok(count($gap['gap']) === 3, 'gap = competitor keywords own site lacks');
ok($gap['gap'][0]['keyword'] === 'widget reviews' && $gap['gap'][0]['competitor_count'] === 2,
   'gap sorted by competitor coverage');
ok(count($gap['shared']) === 1 && $gap['own_unique'] === ['our unique'], 'shared + own-unique classified');

/* --- CSV export safety --- */
ok(str_contains(to_csv([['=SUM(A1:A2)','a"b']]), "\"'=SUM(A1:A2)\",\"a\"\"b\""), 'CSV formula-injection guard + quoting');

/* --- DB flow with injected fetcher (no network) --- */
$pdo = db();
$user = fetch_one($pdo,"SELECT * FROM users WHERE email='user@example.com'");
$admin = fetch_one($pdo,"SELECT * FROM users WHERE email='admin@example.com'");
ok($user && password_verify('User@12345',$user['password_hash']), 'demo user seeded with hashed password');
$sampleProject = fetch_one($pdo,"SELECT * FROM projects WHERE name LIKE 'Sample%'");
ok($sampleProject && count(project_sites($pdo,(int)$sampleProject['id'])) === 3, 'sample project seeded (own + 2 competitors)');
$sampleSnap = fetch_one($pdo,"SELECT * FROM page_snapshots WHERE source='sample' LIMIT 1");
ok($sampleSnap !== null, 'seeded snapshots labelled source=sample');
$gapSeed = gap_for_project($pdo,(int)$sampleProject['id']);
ok(count($gapSeed['gap']) >= 3, 'sample keyword gap computed');

$now = fmt_utc(now_utc());
$pdo->prepare('INSERT INTO projects (owner_id,name,description,status,created_at,updated_at) VALUES (?,?,?,?,?,?)')
    ->execute([$user['id'],'Test project','','active',$now,$now]);
$project = fetch_one($pdo,'SELECT * FROM projects WHERE id=?',[(int)$pdo->lastInsertId()]);
add_site($pdo,$project,'Ours','ours.example',true);
add_site($pdo,$project,'Rival','https://rival.example/',false);
throws(fn() => add_site($pdo,$project,'Dup','https://rival.example/',false), 'duplicate site URL rejected');
throws(fn() => add_site($pdo,$project,'Bad','https://localhost/admin',false), 'internal site URL rejected at add');
throws(fn() => add_site($pdo,$project,'Meta','https://169.254.169.254/latest/meta-data',false), 'metadata IP site rejected at add');
ok(get_project_owned($pdo,(int)$project['id'],(int)$admin['id'],false) === null, 'other user cannot access project (IDOR)');
ok(get_project_owned($pdo,(int)$project['id'],(int)$admin['id'],true) !== null, 'admin can access any project');

$fetcher = function (string $url) {
    if (str_contains($url,'rival')) {
        return ['ok'=>false,'error'=>'Fetch failed: simulated outage','final_url'=>$url,'status'=>0,
            'headers'=>[],'body'=>'','fetch_ms'=>10,'bytes'=>0,'redirects'=>0];
    }
    $body = '<html lang="en"><head><title>Our Test Page Title Here</title>'
        . '<meta name="description" content="A test meta description that is long enough to score well in checks.">'
        . '<meta name="viewport" content="width=device-width"></head><body><h1>Hello</h1><h2>A</h2><h2>B</h2><h2>C</h2><p>'
        . str_repeat('useful content here ', 120) . '</p><a href="/x">x</a></body></html>';
    return ['ok'=>true,'error'=>'','final_url'=>$url,'status'=>200,'headers'=>['server'=>'Apache'],
        'body'=>$body,'fetch_ms'=>123,'bytes'=>strlen($body),'redirects'=>0];
};
$run = run_analysis($pdo,$project,(int)$user['id'],$fetcher);
ok($run['status'] === 'partial', 'run with one failure = partial (honest state)');
$snaps = fetch_all($pdo,'SELECT * FROM page_snapshots WHERE project_id=?',[$project['id']]);
ok(count($snaps) === 2, 'snapshot stored per site incl. failure');
$failed = fetch_one($pdo,'SELECT * FROM page_snapshots WHERE project_id=? AND ok=0',[$project['id']]);
ok($failed && str_contains($failed['error'],'simulated outage') && (int)$failed['score'] === 0,
   'failed fetch stored as error, no invented metrics');
$good = fetch_one($pdo,'SELECT * FROM page_snapshots WHERE project_id=? AND ok=1',[$project['id']]);
ok($good && (int)$good['score'] > 50 && $good['source'] === 'live', 'successful snapshot scored, source=live');

/* Change detection: second run with changed title/words */
$fetcher2 = function (string $url) use ($fetcher) {
    $r = $fetcher($url);
    if ($r['ok']) $r['body'] = str_replace('Our Test Page Title Here','Our Brand New Title For Testing',$r['body'])
        . '<h2>Extra section</h2>';
    return $r;
};
run_analysis($pdo,$project,(int)$user['id'],$fetcher2);
$latest = fetch_one($pdo,'SELECT * FROM page_snapshots WHERE project_id=? AND ok=1 ORDER BY id DESC LIMIT 1',[$project['id']]);
$prev = previous_snapshot($pdo,$latest);
ok($prev !== null, 'previous snapshot found');
$diff = diff_snapshots($prev,$latest);
ok(array_filter($diff['changes'], fn($c) => $c['field'] === 'Title') !== [], 'title change detected');
ok($diff['content_changed'] === true, 'content hash change detected');

/* Keyword import dedupe at DB level */
$sites = project_sites($pdo,(int)$project['id']);
$added1 = import_keywords($pdo,$sites[0],parse_keyword_csv("alpha\nbeta"),'csv');
$added2 = import_keywords($pdo,$sites[0],parse_keyword_csv("alpha\ngamma"),'csv');
ok($added1 === 2 && $added2 === 1, 'keyword import dedupes existing');

/* Cron: stale run failed, opted-in project re-analyzed via injected fetcher */
$pdo->prepare("INSERT INTO analysis_runs (project_id,owner_id,status,started_at) VALUES (?,?, 'running', ?)")
    ->execute([$project['id'],$user['id'],fmt_utc(now_utc()->modify('-3 days'))]);
$pdo->prepare('UPDATE projects SET auto_reanalyze_days=1 WHERE id=?')->execute([$project['id']]);
$pdo->prepare('UPDATE analysis_runs SET started_at=? WHERE project_id=? AND status IN (\'completed\',\'partial\',\'failed\')')
    ->execute([fmt_utc(now_utc()->modify('-3 days')),$project['id']]);
$res = run_cron($pdo,$fetcher);
ok($res['stale_runs_failed'] >= 1, 'cron fails stale running runs');
ok($res['projects_reanalyzed'] >= 1, 'cron re-analyzes opted-in due project');

/* Rate limit */
$allowed = 0;
for ($i = 0; $i < 5; $i++) if (rate_limit_ok($pdo,'test','1.2.3.4',3)) $allowed++;
ok($allowed === 3, 'rate limit caps attempts per hour');

echo "\n$pass passed, $fail failed\n";
@unlink($tmp); @unlink($tmp.'-wal'); @unlink($tmp.'-shm');
exit($fail ? 1 : 0);
