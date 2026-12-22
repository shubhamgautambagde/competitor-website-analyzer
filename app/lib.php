<?php
declare(strict_types=1);

/* Competitor Website Analyzer — core library.
   Production: MySQL 8 via config.php (see config.example.php / installer).
   No config.php => clearly bannered SQLite DEMO with labelled sample data.
   Analysis = polite fetch of ONE public page per site (SSRF-safe) + explainable
   heuristics over its HTML/headers. No traffic/keyword/backlink estimates are
   invented: those need a licensed third-party API (not connected). */

function app_root(): string { return dirname(__DIR__); }
function e($v): string { return htmlspecialchars((string)($v ?? ''), ENT_QUOTES, 'UTF-8'); }
function now_utc(): DateTimeImmutable { return new DateTimeImmutable('now', new DateTimeZone('UTC')); }
function fmt_utc(DateTimeImmutable $d): string { return $d->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d H:i:s'); }
function display_dt(?string $utc, string $tz = 'Asia/Kolkata'): string {
    if (!$utc) return '—';
    try { $z = new DateTimeZone($tz); } catch (Throwable) { $z = new DateTimeZone('UTC'); }
    try { return (new DateTimeImmutable($utc, new DateTimeZone('UTC')))->setTimezone($z)->format('d M Y, h:i A'); }
    catch (Throwable) { return $utc; }
}
function valid_tz(string $tz): bool { return in_array($tz, timezone_identifiers_list(), true); }

function load_config(): ?array {
    $f = app_root() . '/config.php';
    if (is_file($f)) { $c = require $f; if (is_array($c)) return $c; }
    return null;
}
function is_demo(): bool { return load_config() === null; }

function db(): PDO {
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $cfg = load_config();
    if ($cfg && ($cfg['driver'] ?? '') === 'mysql') {
        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
            $cfg['host'], (int)($cfg['port'] ?? 3306), $cfg['database']);
        $pdo = new PDO($dsn, $cfg['username'], $cfg['password'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        $pdo->exec("SET time_zone = '+00:00'");
        return $pdo;
    }
    $path = getenv('APP_DB_PATH') ?: (app_root() . '/storage/demo.sqlite');
    $fresh = !is_file($path);
    $pdo = new PDO('sqlite:' . $path, null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec('PRAGMA journal_mode = WAL');
    if ($fresh) { create_schema_sqlite($pdo); seed_demo($pdo); }
    return $pdo;
}

function create_schema_sqlite(PDO $pdo): void {
    $sql = [
    "CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', is_active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS projects (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, name TEXT NOT NULL, description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'active', auto_reanalyze_days INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id, status)",
    "CREATE TABLE IF NOT EXISTS target_sites (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, label TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, is_own INTEGER NOT NULL DEFAULT 0, notes TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(project_id, url))",
    "CREATE INDEX IF NOT EXISTS idx_sites_project ON target_sites(project_id, is_own)",
    "CREATE TABLE IF NOT EXISTS analysis_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, owner_id INTEGER, status TEXT NOT NULL DEFAULT 'running', detail TEXT DEFAULT '', started_at TEXT NOT NULL, finished_at TEXT)",
    "CREATE INDEX IF NOT EXISTS idx_runs_project ON analysis_runs(project_id, started_at)",
    "CREATE TABLE IF NOT EXISTS page_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, site_id INTEGER NOT NULL, project_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'live', url_final TEXT DEFAULT '', http_status INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL DEFAULT 0, error TEXT DEFAULT '', title TEXT DEFAULT '', meta_description TEXT DEFAULT '', meta_keywords TEXT DEFAULT '', canonical TEXT DEFAULT '', lang TEXT DEFAULT '', word_count INTEGER NOT NULL DEFAULT 0, h1_count INTEGER NOT NULL DEFAULT 0, h2_count INTEGER NOT NULL DEFAULT 0, h3_count INTEGER NOT NULL DEFAULT 0, headings_json TEXT DEFAULT '[]', internal_links INTEGER NOT NULL DEFAULT 0, external_links INTEGER NOT NULL DEFAULT 0, images_total INTEGER NOT NULL DEFAULT 0, images_alt INTEGER NOT NULL DEFAULT 0, scripts INTEGER NOT NULL DEFAULT 0, stylesheets INTEGER NOT NULL DEFAULT 0, schema_types_json TEXT DEFAULT '[]', tech_hints_json TEXT DEFAULT '[]', headers_json TEXT DEFAULT '{}', content_hash TEXT DEFAULT '', fetch_ms INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0, score_json TEXT DEFAULT '[]', findings_json TEXT DEFAULT '[]', created_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_snap_site ON page_snapshots(site_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_snap_project ON page_snapshots(project_id, created_at)",
    "CREATE TABLE IF NOT EXISTS site_keywords (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER NOT NULL, project_id INTEGER NOT NULL, keyword TEXT NOT NULL, volume_note TEXT DEFAULT '', position_note TEXT DEFAULT '', source TEXT NOT NULL DEFAULT 'manual', created_at TEXT NOT NULL, UNIQUE(site_id, keyword))",
    "CREATE INDEX IF NOT EXISTS idx_kw_project ON site_keywords(project_id, keyword)",
    "CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT DEFAULT '', action TEXT NOT NULL, detail TEXT DEFAULT '', created_at TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rate_limits (id INTEGER PRIMARY KEY AUTOINCREMENT, bucket TEXT NOT NULL, ip_hash TEXT NOT NULL, created_at TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS idx_rate ON rate_limits(bucket, ip_hash, created_at)",
    ];
    foreach ($sql as $s) $pdo->exec($s);
}

function setting(PDO $pdo, string $k, string $default = ''): string {
    $st = $pdo->prepare('SELECT v FROM settings WHERE k = ?'); $st->execute([$k]);
    $v = $st->fetchColumn(); return $v === false ? $default : (string)$v;
}
function set_setting(PDO $pdo, string $k, string $v): void {
    if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
        $pdo->prepare('INSERT INTO settings (k,v) VALUES (?,?) ON DUPLICATE KEY UPDATE v=VALUES(v)')->execute([$k,$v]);
    } else {
        $pdo->prepare('INSERT INTO settings (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v')->execute([$k,$v]);
    }
}
function audit(PDO $pdo, string $actor, string $action, string $detail = ''): void {
    $pdo->prepare('INSERT INTO audit_logs (actor,action,detail,created_at) VALUES (?,?,?,?)')
        ->execute([$actor,$action,substr($detail,0,500),fmt_utc(now_utc())]);
}
function fetch_one(PDO $pdo, string $sql, array $p = []): ?array {
    $st = $pdo->prepare($sql); $st->execute($p); $r = $st->fetch(); return $r ?: null;
}
function fetch_all(PDO $pdo, string $sql, array $p = []): array {
    $st = $pdo->prepare($sql); $st->execute($p); return $st->fetchAll();
}
function rate_limit_ok(PDO $pdo, string $bucket, string $ip, int $maxPerHour): bool {
    $hash = hash('sha256', $ip);
    $since = fmt_utc(now_utc()->modify('-1 hour'));
    $c = fetch_one($pdo,'SELECT COUNT(*) AS c FROM rate_limits WHERE bucket=? AND ip_hash=? AND created_at>?',[$bucket,$hash,$since]);
    if ((int)$c['c'] >= $maxPerHour) return false;
    $pdo->prepare('INSERT INTO rate_limits (bucket,ip_hash,created_at) VALUES (?,?,?)')->execute([$bucket,$hash,fmt_utc(now_utc())]);
    return true;
}

/* ================= URL validation + SSRF defence ================= */

/** Normalise user input to an http(s) URL or return null. Only default ports,
    no credentials, no fragment. Bare domains get https://. */
function normalize_url(string $input): ?string {
    $u = trim($input);
    if ($u === '' || strlen($u) > 2048) return null;
    if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $u)) $u = 'https://' . $u;
    $p = parse_url($u);
    if ($p === false || empty($p['host'])) return null;
    $scheme = strtolower($p['scheme'] ?? '');
    if (!in_array($scheme, ['http','https'], true)) return null;
    if (isset($p['user']) || isset($p['pass'])) return null;
    if (isset($p['port']) && !in_array((int)$p['port'], [80,443], true)) return null;
    $host = strtolower(trim($p['host'], "[] \t"));
    if ($host === '' || preg_match('/\s/', $host)) return null;
    // Block obvious internal names before any DNS lookup.
    if ($host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local')
        || str_ends_with($host, '.internal') || str_ends_with($host, '.intranet')
        || str_ends_with($host, '.home') || str_ends_with($host, '.corp')) return null;
    $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
    if (!$isIp && !preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/', $host)) return null;
    $path = $p['path'] ?? '/'; if ($path === '') $path = '/';
    $hostOut = str_contains($host, ':') ? '[' . $host . ']' : $host;
    $port = isset($p['port']) ? ':' . (int)$p['port'] : '';
    $query = isset($p['query']) && $p['query'] !== '' ? '?' . $p['query'] : '';
    return $scheme . '://' . $hostOut . $port . $path . $query;
}
function url_host(string $url): string {
    $h = parse_url($url, PHP_URL_HOST) ?: '';
    return strtolower(trim((string)$h, '[]'));
}

/** True if the IP is private, reserved, loopback, link-local, CGNAT,
    multicast, documentation, or an IPv4-mapped variant of any of those. */
function is_blocked_ip(string $ip): bool {
    $ip = trim($ip, "[] \t");
    // Unwrap IPv4-mapped / compatible IPv6 (::ffff:127.0.0.1).
    if (preg_match('/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i', $ip, $m)) $ip = $m[1];
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $long = ip2long($ip);
        $ranges = [
            ['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],
            ['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],
            ['192.88.99.0',24],['192.168.0.0',16],['198.51.100.0',24],
            ['198.18.0.0',15],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4],
        ];
        foreach ($ranges as [$base,$bits]) {
            $mask = $bits === 0 ? 0 : (~0 << (32 - $bits));
            if (($long & $mask) === (ip2long($base) & $mask)) return true;
        }
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $bin = inet_pton($ip);
        if ($bin === false) return true;
        // :: (unspecified), ::1 loopback
        if ($bin === inet_pton('::') || $bin === inet_pton('::1')) return true;
        $b0 = ord($bin[0]); $b1 = ord($bin[1]);
        if (($b0 & 0xfe) === 0xfc) return true;              // fc00::/7 unique-local
        if ($b0 === 0xfe && ($b1 & 0xc0) === 0x80) return true; // fe80::/10 link-local
        if ($b0 === 0xff) return true;                        // ff00::/8 multicast
        if ($b0 === 0x20 && $b1 === 0x01 && ord($bin[2]) === 0x0d && ord($bin[3]) === 0xb8) return true; // 2001:db8::/32 docs
        if ($b0 === 0x01 && $b1 === 0x00) return true;        // 100::/64 discard (approx /8 guard)
        return false;
    }
    return true; // not an IP at all => block
}

/** Resolve a host to IPs (A + AAAA). Returns [] on failure. */
function resolve_host_ips(string $host): array {
    if (filter_var($host, FILTER_VALIDATE_IP)) return [$host];
    $ips = [];
    $records = @dns_get_record($host, DNS_A + DNS_AAAA);
    if (is_array($records)) foreach ($records as $r) {
        if (!empty($r['ip'])) $ips[] = $r['ip'];
        if (!empty($r['ipv6'])) $ips[] = $r['ipv6'];
    }
    if (!$ips) { $by = @gethostbynamel($host); if (is_array($by)) $ips = $by; }
    return array_values(array_unique($ips));
}

/** Validate a URL is safe to fetch: scheme/host rules + EVERY resolved IP
    must be public. $resolver is injectable for tests.
    Returns ['ok'=>bool,'error'=>string,'url'=>?string,'host'=>string,'ips'=>array] */
function validate_public_url(string $input, ?callable $resolver = null): array {
    $url = normalize_url($input);
    if ($url === null) return ['ok'=>false,'error'=>'Enter a valid public http(s) URL (internal/local addresses are blocked).','url'=>null,'host'=>'','ips'=>[]];
    $host = url_host($url);
    $resolver = $resolver ?? 'resolve_host_ips';
    $ips = $resolver($host);
    if (!$ips) return ['ok'=>false,'error'=>"Could not resolve host '$host' (DNS lookup failed).",'url'=>$url,'host'=>$host,'ips'=>[]];
    foreach ($ips as $ip) {
        if (is_blocked_ip((string)$ip)) {
            return ['ok'=>false,'error'=>"Blocked: '$host' resolves to a private/reserved address. Internal URLs are never fetched.",'url'=>$url,'host'=>$host,'ips'=>$ips];
        }
    }
    return ['ok'=>true,'error'=>'','url'=>$url,'host'=>$host,'ips'=>$ips];
}

/* ================= Public page fetch (real, bounded) ================= */

/** Fetch one public page. Manual redirects (max 3, each re-validated),
    connect 5s / total 12s, body cap 1.5 MB, pinned to a validated IP via
    CURLOPT_RESOLVE so DNS cannot rebind between check and connect.
    Returns result array; failures are honest errors, never fake data. */
function fetch_public_page(string $input, ?callable $resolver = null): array {
    $fail = fn(string $msg, string $url = '') => ['ok'=>false,'error'=>$msg,'final_url'=>$url,
        'status'=>0,'headers'=>[],'body'=>'','fetch_ms'=>0,'bytes'=>0,'redirects'=>0];
    if (!extension_loaded('curl')) return $fail('PHP cURL extension is not available on this server, so live fetching is disabled.');
    $current = $input;
    $redirects = 0;
    $started = microtime(true);
    while (true) {
        $v = validate_public_url($current, $resolver);
        if (!$v['ok']) return $fail($v['error'], (string)($v['url'] ?? ''));
        $url = $v['url']; $host = $v['host'];
        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        $port = (int)(parse_url($url, PHP_URL_PORT) ?: ($scheme === 'https' ? 443 : 80));
        $ip = (string)$v['ips'][0];
        $headers = []; $body = ''; $tooBig = false;
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 12,
            CURLOPT_USERAGENT => 'CompetitorAnalyzer/1.0 (+public page metadata check)',
            CURLOPT_HTTPHEADER => ['Accept: text/html,application/xhtml+xml'],
            CURLOPT_ENCODING => '',
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$headers) {
                $len = strlen($line);
                $parts = explode(':', $line, 2);
                if (count($parts) === 2) $headers[strtolower(trim($parts[0]))] = trim($parts[1]);
                return $len;
            },
            CURLOPT_WRITEFUNCTION => function ($ch, string $chunk) use (&$body, &$tooBig) {
                if (strlen($body) + strlen($chunk) > 1500000) { $tooBig = true; return 0; }
                $body .= $chunk; return strlen($chunk);
            },
        ]);
        // Pin DNS to the validated IP (hostname still used for TLS/SNI/Host).
        if (!filter_var($host, FILTER_VALIDATE_IP)) {
            curl_setopt($ch, CURLOPT_RESOLVE, [strtolower($host) . ':' . $port . ':' . $ip]);
        }
        $okExec = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch); $errmsg = curl_error($ch);
        curl_close($ch);
        $ms = (int)round((microtime(true) - $started) * 1000);
        if ($tooBig) return ['ok'=>false,'error'=>'Page exceeded the 1.5 MB analysis cap; snapshot not stored from a truncated body.',
            'final_url'=>$url,'status'=>$status,'headers'=>$headers,'body'=>'','fetch_ms'=>$ms,'bytes'=>strlen($body),'redirects'=>$redirects];
        if ($okExec === false || $errno !== 0) {
            return ['ok'=>false,'error'=>'Fetch failed: ' . ($errmsg ?: 'network error') . ' (site may be down, slow, or blocking bots).',
                'final_url'=>$url,'status'=>$status,'headers'=>$headers,'body'=>'','fetch_ms'=>$ms,'bytes'=>0,'redirects'=>$redirects];
        }
        if (in_array($status, [301,302,303,307,308], true) && !empty($headers['location'])) {
            if ($redirects >= 3) return $fail('Too many redirects (max 3 followed).', $url);
            $next = resolve_relative_url($url, $headers['location']);
            if ($next === null) return $fail('Redirect to an invalid URL was blocked.', $url);
            $current = $next; $redirects++; continue;
        }
        $ctype = strtolower($headers['content-type'] ?? '');
        if ($status >= 400) {
            return ['ok'=>false,'error'=>"Site returned HTTP $status.",'final_url'=>$url,'status'=>$status,
                'headers'=>$headers,'body'=>'','fetch_ms'=>$ms,'bytes'=>strlen($body),'redirects'=>$redirects];
        }
        if ($ctype !== '' && !str_contains($ctype,'text/html') && !str_contains($ctype,'application/xhtml')) {
            return ['ok'=>false,'error'=>'URL did not return an HTML page (content-type: ' . substr($ctype,0,60) . ').',
                'final_url'=>$url,'status'=>$status,'headers'=>$headers,'body'=>'','fetch_ms'=>$ms,'bytes'=>strlen($body),'redirects'=>$redirects];
        }
        return ['ok'=>true,'error'=>'','final_url'=>$url,'status'=>$status,'headers'=>$headers,
            'body'=>$body,'fetch_ms'=>$ms,'bytes'=>strlen($body),'redirects'=>$redirects];
    }
}

/** Resolve a possibly-relative href against a base URL. Null for non-http(s). */
function resolve_relative_url(string $base, string $href): ?string {
    $href = trim(html_entity_decode($href, ENT_QUOTES, 'UTF-8'));
    if ($href === '' || str_starts_with($href,'#')) return null;
    if (preg_match('#^(mailto|tel|javascript|data|blob|sms):#i', $href)) return null;
    if (preg_match('#^https?://#i', $href)) return normalize_url($href);
    if (str_starts_with($href,'//')) {
        $scheme = parse_url($base, PHP_URL_SCHEME) ?: 'https';
        return normalize_url($scheme . ':' . $href);
    }
    $p = parse_url($base);
    if (!$p || empty($p['host'])) return null;
    $origin = $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    if (str_starts_with($href,'/')) return normalize_url($origin . $href);
    if (str_starts_with($href,'?')) return normalize_url($origin . ($p['path'] ?? '/') . $href);
    $dir = preg_replace('#/[^/]*$#', '/', $p['path'] ?? '/');
    // Collapse ./ and ../ segments.
    $path = $dir . $href;
    $parts = [];
    foreach (explode('/', $path) as $seg) {
        if ($seg === '.' ) continue;
        if ($seg === '..') { array_pop($parts); continue; }
        $parts[] = $seg;
    }
    return normalize_url($origin . implode('/', $parts));
}

/* ================= HTML analysis (explainable heuristics) ================= */

function clean_text(string $s): string {
    return trim(preg_replace('/\s+/u', ' ', html_entity_decode(strip_tags($s), ENT_QUOTES, 'UTF-8')) ?? '');
}

/** Extract metadata/structure from HTML. Pure function — unit tested.
    $headers: lowercase-name => value. Returns metrics array. */
function analyze_html(string $html, string $baseUrl, array $headers = []): array {
    $get = function (string $pattern) use ($html): string {
        return preg_match($pattern, $html, $m) ? clean_text($m[1]) : '';
    };
    $title = $get('#<title[^>]*>(.*?)</title>#is');
    $meta = function (string $name) use ($html): string {
        $patterns = [
            '#<meta[^>]+(?:name|property)\s*=\s*["\']' . preg_quote($name,'#') . '["\'][^>]*content\s*=\s*["\']([^"\']*)["\']#i',
            '#<meta[^>]+content\s*=\s*["\']([^"\']*)["\'][^>]*(?:name|property)\s*=\s*["\']' . preg_quote($name,'#') . '["\']#i',
        ];
        foreach ($patterns as $pat) if (preg_match($pat, $html, $m)) return clean_text($m[1]);
        return '';
    };
    $canonical = '';
    if (preg_match('#<link[^>]+rel\s*=\s*["\'][^"\']*canonical[^"\']*["\'][^>]*href\s*=\s*["\']([^"\']+)["\']#i', $html, $m)
        || preg_match('#<link[^>]+href\s*=\s*["\']([^"\']+)["\'][^>]*rel\s*=\s*["\'][^"\']*canonical[^"\']*["\']#i', $html, $m)) {
        $canonical = resolve_relative_url($baseUrl, $m[1]) ?? trim($m[1]);
    }
    $lang = '';
    if (preg_match('#<html[^>]+lang\s*=\s*["\']([^"\']+)["\']#i', $html, $m)) $lang = substr(trim($m[1]),0,20);

    $headings = []; $counts = [1=>0,2=>0,3=>0];
    if (preg_match_all('#<h([1-3])[^>]*>(.*?)</h\1>#is', $html, $mm, PREG_SET_ORDER)) {
        foreach ($mm as $h) {
            $lvl = (int)$h[1]; $counts[$lvl]++;
            if (count($headings) < 60) $headings[] = ['level'=>$lvl,'text'=>substr(clean_text($h[2]),0,200)];
        }
    }
    // Visible word count: drop script/style/noscript/comments, then tags.
    $visible = preg_replace('#<(script|style|noscript|svg)[^>]*>.*?</\1>#is', ' ', $html) ?? $html;
    $visible = preg_replace('/<!--.*?-->/s', ' ', $visible) ?? $visible;
    $text = clean_text($visible);
    $words = $text === '' ? 0 : count(preg_split('/\s+/u', $text) ?: []);

    $baseHost = url_host($baseUrl);
    $internal = 0; $external = 0; $extHosts = [];
    if (preg_match_all('#<a[^>]+href\s*=\s*["\']([^"\']*)["\']#i', $html, $mm)) {
        foreach ($mm[1] as $href) {
            $abs = resolve_relative_url($baseUrl, $href);
            if ($abs === null) continue;
            $h = url_host($abs);
            if ($h === $baseHost || str_ends_with($h, '.' . $baseHost) || str_ends_with($baseHost, '.' . $h)) $internal++;
            else { $external++; $extHosts[$h] = true; }
        }
    }
    $images = 0; $imagesAlt = 0;
    if (preg_match_all('#<img\b[^>]*>#i', $html, $mm)) {
        foreach ($mm[0] as $tag) {
            $images++;
            if (preg_match('/\balt\s*=\s*["\']\s*[^"\']+["\']/i', $tag)) $imagesAlt++;
        }
    }
    $scripts = preg_match_all('#<script\b[^>]*\bsrc\s*=#i', $html) ?: 0;
    $styles = preg_match_all('#<link[^>]+rel\s*=\s*["\'][^"\']*stylesheet[^"\']*["\']#i', $html) ?: 0;

    // Schema.org types from JSON-LD + microdata itemtype.
    $schemaTypes = [];
    if (preg_match_all('#<script[^>]+type\s*=\s*["\']application/ld\+json["\'][^>]*>(.*?)</script>#is', $html, $mm)) {
        foreach ($mm[1] as $json) {
            $data = json_decode(trim($json), true);
            if (is_array($data)) collect_schema_types($data, $schemaTypes);
        }
    }
    if (preg_match_all('#itemtype\s*=\s*["\']https?://schema\.org/([A-Za-z]+)["\']#i', $html, $mm)) {
        foreach ($mm[1] as $t) $schemaTypes[$t] = true;
    }
    $schemaTypes = array_keys($schemaTypes); sort($schemaTypes);

    return [
        'title'=>$title, 'title_len'=>mb_strlen($title),
        'meta_description'=>$meta('description'), 'meta_keywords'=>$meta('keywords'),
        'meta_robots'=>$meta('robots'), 'viewport'=>$meta('viewport'),
        'og_title'=>$meta('og:title'), 'og_description'=>$meta('og:description'),
        'canonical'=>$canonical, 'lang'=>$lang,
        'word_count'=>$words,
        'h1_count'=>$counts[1],'h2_count'=>$counts[2],'h3_count'=>$counts[3],
        'headings'=>$headings,
        'internal_links'=>$internal,'external_links'=>$external,
        'external_hosts'=>array_slice(array_keys($extHosts),0,20),
        'images_total'=>$images,'images_alt'=>$imagesAlt,
        'scripts'=>$scripts,'stylesheets'=>$styles,
        'schema_types'=>$schemaTypes,
        'tech_hints'=>tech_hints($html, $headers),
        'https'=>str_starts_with(strtolower($baseUrl),'https://'),
    ];
}
function collect_schema_types(array $data, array &$out): void {
    foreach ($data as $k => $v) {
        if ($k === '@type') {
            foreach ((array)$v as $t) if (is_string($t) && $t !== '') $out[substr($t,0,60)] = true;
        } elseif (is_array($v)) collect_schema_types($v, $out);
    }
}

/** Technology hints with the evidence that triggered each one.
    Heuristics only — labelled "hint" in the UI, never a certainty. */
function tech_hints(string $html, array $headers): array {
    $hints = [];
    $add = function (string $name, string $evidence) use (&$hints) { $hints[] = ['name'=>$name,'evidence'=>$evidence]; };
    $server = strtolower($headers['server'] ?? '');
    if (str_contains($server,'nginx')) $add('Nginx','Server header: ' . ($headers['server'] ?? ''));
    if (str_contains($server,'apache')) $add('Apache','Server header: ' . ($headers['server'] ?? ''));
    if (str_contains($server,'cloudflare') || isset($headers['cf-ray'])) $add('Cloudflare','cf-ray / Server header present');
    if (str_contains($server,'litespeed')) $add('LiteSpeed','Server header: ' . ($headers['server'] ?? ''));
    if (!empty($headers['x-powered-by'])) $add('X-Powered-By: ' . substr($headers['x-powered-by'],0,40), 'Response header');
    if (!empty($headers['x-shopify-stage']) || str_contains($html,'cdn.shopify.com')) $add('Shopify','cdn.shopify.com assets / Shopify header');
    if (str_contains($html,'wp-content/') || str_contains($html,'wp-includes/')) $add('WordPress','wp-content/wp-includes paths in HTML');
    if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']/i', $html, $m)) $add('Generator: ' . substr(clean_text($m[1]),0,40),'meta generator tag');
    if (str_contains($html,'static.wixstatic.com') || str_contains($html,'wix.com')) $add('Wix','wixstatic assets in HTML');
    if (str_contains($html,'squarespace')) $add('Squarespace','squarespace references in HTML');
    if (str_contains($html,'__NEXT_DATA__') || str_contains($html,'/_next/static/')) $add('Next.js','__NEXT_DATA__ / _next assets');
    if (str_contains($html,'data-reactroot') || str_contains($html,'react.production')) $add('React','React markers in HTML');
    if (str_contains($html,'googletagmanager.com')) $add('Google Tag Manager','googletagmanager.com script');
    if (preg_match('/gtag\(|google-analytics\.com|G-[A-Z0-9]{6,}/', $html)) $add('Google Analytics','gtag / GA measurement ID pattern');
    if (str_contains($html,'connect.facebook.net')) $add('Meta Pixel','connect.facebook.net script');
    if (str_contains($html,'jquery')) $add('jQuery','jquery reference in HTML');
    if (str_contains($html,'bootstrap')) $add('Bootstrap','bootstrap reference in HTML');
    if (!empty($headers['strict-transport-security'])) $add('HSTS enabled','Strict-Transport-Security header');
    if (!empty($headers['content-security-policy'])) $add('CSP header','Content-Security-Policy header');
    // De-duplicate by name.
    $seen = []; $out = [];
    foreach ($hints as $h) if (!isset($seen[$h['name']])) { $seen[$h['name']] = true; $out[] = $h; }
    return $out;
}

/** Explainable 0–100 on-page scorecard. Same definition for every site.
    Returns ['score'=>int,'breakdown'=>[['label','points','max','note'],...]] */
function score_metrics(array $m, int $fetchMs = 0): array {
    $rows = [];
    $add = function (string $label, int $pts, int $max, string $note) use (&$rows) {
        $rows[] = ['label'=>$label,'points'=>max(0,min($max,$pts)),'max'=>$max,'note'=>$note];
    };
    $tl = (int)($m['title_len'] ?? mb_strlen($m['title'] ?? ''));
    $add('Title tag', $tl === 0 ? 0 : ($tl >= 15 && $tl <= 65 ? 15 : 8), 15,
        $tl === 0 ? 'Missing title' : "$tl characters (ideal roughly 15–65)");
    $dl = mb_strlen($m['meta_description'] ?? '');
    $add('Meta description', $dl === 0 ? 0 : ($dl >= 50 && $dl <= 170 ? 15 : 8), 15,
        $dl === 0 ? 'Missing meta description' : "$dl characters (ideal roughly 50–170)");
    $h1 = (int)($m['h1_count'] ?? 0);
    $add('Single H1', $h1 === 1 ? 10 : ($h1 > 1 ? 4 : 0), 10, "$h1 H1 heading(s) found");
    $h2 = (int)($m['h2_count'] ?? 0);
    $add('Heading structure (H2s)', $h2 >= 3 ? 10 : ($h2 >= 1 ? 6 : 0), 10, "$h2 H2 heading(s)");
    $w = (int)($m['word_count'] ?? 0);
    $add('Content depth (visible words)', $w >= 800 ? 15 : ($w >= 300 ? 11 : ($w >= 100 ? 6 : ($w > 0 ? 2 : 0))), 15, "$w visible words");
    $il = (int)($m['internal_links'] ?? 0);
    $add('Internal linking', $il >= 20 ? 10 : ($il >= 5 ? 7 : ($il >= 1 ? 3 : 0)), 10, "$il internal link(s)");
    $img = (int)($m['images_total'] ?? 0); $alt = (int)($m['images_alt'] ?? 0);
    $add('Image alt coverage', $img === 0 ? 5 : (int)round(5 * $alt / max(1,$img)), 5,
        $img === 0 ? 'No images on page' : "$alt of $img images have alt text");
    $add('Canonical URL', !empty($m['canonical']) ? 5 : 0, 5, !empty($m['canonical']) ? 'Canonical present' : 'No canonical link');
    $add('Mobile viewport', !empty($m['viewport']) ? 5 : 0, 5, !empty($m['viewport']) ? 'Viewport meta present' : 'No viewport meta');
    $add('Structured data (schema.org)', !empty($m['schema_types']) ? 5 : 0, 5,
        !empty($m['schema_types']) ? implode(', ', array_slice($m['schema_types'],0,4)) : 'No schema types detected');
    $add('HTTPS', !empty($m['https']) ? 5 : 0, 5, !empty($m['https']) ? 'Served over HTTPS' : 'Not HTTPS');
    $total = 0; foreach ($rows as $r) $total += $r['points'];
    return ['score'=>$total,'breakdown'=>$rows];
}

function findings_for(array $m): array {
    $f = [];
    if (($m['title'] ?? '') === '') $f[] = 'Missing <title> — add a descriptive title (15–65 chars).';
    if (($m['meta_description'] ?? '') === '') $f[] = 'Missing meta description — search snippets will be auto-generated.';
    if ((int)($m['h1_count'] ?? 0) === 0) $f[] = 'No H1 heading found.';
    if ((int)($m['h1_count'] ?? 0) > 1) $f[] = 'Multiple H1 headings (' . (int)$m['h1_count'] . ') — usually one clear H1 is better.';
    if ((int)($m['word_count'] ?? 0) < 300) $f[] = 'Thin visible content (' . (int)($m['word_count'] ?? 0) . ' words) vs a 300+ word baseline.';
    if ((int)($m['internal_links'] ?? 0) < 5) $f[] = 'Few internal links (' . (int)($m['internal_links'] ?? 0) . ') — weak internal linking signal.';
    $img = (int)($m['images_total'] ?? 0); $alt = (int)($m['images_alt'] ?? 0);
    if ($img > 0 && $alt < $img) $f[] = ($img - $alt) . " of $img images missing alt text.";
    if (empty($m['canonical'])) $f[] = 'No canonical URL declared.';
    if (empty($m['viewport'])) $f[] = 'No mobile viewport meta tag.';
    if (empty($m['schema_types'])) $f[] = 'No schema.org structured data detected.';
    if (empty($m['https'])) $f[] = 'Page is not served over HTTPS.';
    if (!$f) $f[] = 'No basic on-page issues detected by these heuristics.';
    return $f;
}

/* ================= Snapshot comparison / change detection ================= */

function snapshot_metrics(array $snap): array {
    $headings = json_decode($snap['headings_json'] ?? '[]', true) ?: [];
    $schema = json_decode($snap['schema_types_json'] ?? '[]', true) ?: [];
    $tech = json_decode($snap['tech_hints_json'] ?? '[]', true) ?: [];
    return [
        'title'=>$snap['title'] ?? '', 'title_len'=>mb_strlen($snap['title'] ?? ''),
        'meta_description'=>$snap['meta_description'] ?? '',
        'canonical'=>$snap['canonical'] ?? '', 'lang'=>$snap['lang'] ?? '',
        'word_count'=>(int)($snap['word_count'] ?? 0),
        'h1_count'=>(int)($snap['h1_count'] ?? 0),'h2_count'=>(int)($snap['h2_count'] ?? 0),
        'h3_count'=>(int)($snap['h3_count'] ?? 0),'headings'=>$headings,
        'internal_links'=>(int)($snap['internal_links'] ?? 0),
        'external_links'=>(int)($snap['external_links'] ?? 0),
        'images_total'=>(int)($snap['images_total'] ?? 0),'images_alt'=>(int)($snap['images_alt'] ?? 0),
        'scripts'=>(int)($snap['scripts'] ?? 0),'stylesheets'=>(int)($snap['stylesheets'] ?? 0),
        'schema_types'=>$schema,'tech_hints'=>$tech,
        'score'=>(int)($snap['score'] ?? 0),'http_status'=>(int)($snap['http_status'] ?? 0),
        'fetch_ms'=>(int)($snap['fetch_ms'] ?? 0),'bytes'=>(int)($snap['bytes'] ?? 0),
        'https'=>str_starts_with(strtolower($snap['url_final'] ?? ''),'https://'),
        'viewport'=>'', // not stored separately; score breakdown carries it
    ];
}

/** Diff two snapshots of the same site (old -> new). */
function diff_snapshots(array $old, array $new): array {
    $changes = [];
    $fields = ['title'=>'Title','meta_description'=>'Meta description','canonical'=>'Canonical',
        'word_count'=>'Visible words','h1_count'=>'H1 count','h2_count'=>'H2 count','h3_count'=>'H3 count',
        'internal_links'=>'Internal links','external_links'=>'External links',
        'images_total'=>'Images','images_alt'=>'Images with alt','scripts'=>'External scripts',
        'stylesheets'=>'Stylesheets','score'=>'Score','http_status'=>'HTTP status'];
    foreach ($fields as $k => $label) {
        $a = $old[$k] ?? ''; $b = $new[$k] ?? '';
        if ((string)$a !== (string)$b) {
            $delta = (is_numeric($a) && is_numeric($b)) ? ((int)$b - (int)$a) : null;
            $changes[] = ['field'=>$label,'old'=>(string)$a,'new'=>(string)$b,'delta'=>$delta];
        }
    }
    $head = fn(array $s) => array_map(fn($h) => 'H' . $h['level'] . ': ' . $h['text'],
        json_decode($s['headings_json'] ?? '[]', true) ?: []);
    $oh = $head($old); $nh = $head($new);
    $schema = fn(array $s) => json_decode($s['schema_types_json'] ?? '[]', true) ?: [];
    $tech = fn(array $s) => array_map(fn($t) => is_array($t) ? ($t['name'] ?? '') : (string)$t,
        json_decode($s['tech_hints_json'] ?? '[]', true) ?: []);
    return [
        'changes'=>$changes,
        'headings_added'=>array_values(array_diff($nh,$oh)),
        'headings_removed'=>array_values(array_diff($oh,$nh)),
        'schema_added'=>array_values(array_diff($schema($new),$schema($old))),
        'schema_removed'=>array_values(array_diff($schema($old),$schema($new))),
        'tech_added'=>array_values(array_diff($tech($new),$tech($old))),
        'tech_removed'=>array_values(array_diff($tech($old),$tech($new))),
        'content_changed'=>(($old['content_hash'] ?? '') !== '' && ($old['content_hash'] ?? '') !== ($new['content_hash'] ?? '')),
        'score_delta'=>(int)($new['score'] ?? 0) - (int)($old['score'] ?? 0),
    ];
}

/* ================= Keywords + content gap ================= */

function normalize_keyword(string $kw): string {
    $kw = mb_strtolower(trim(preg_replace('/\s+/u',' ', $kw) ?? ''));
    return substr($kw, 0, 190);
}
/** Parse pasted/uploaded keyword CSV. Accepts: one keyword per line, or
    keyword,volume,position columns (header row optional). Returns rows. */
function parse_keyword_csv(string $text): array {
    $rows = []; $seen = [];
    $lines = preg_split('/\r\n|\r|\n/', $text) ?: [];
    foreach ($lines as $i => $line) {
        $line = trim($line);
        if ($line === '') continue;
        $cols = str_getcsv($line);
        $kw = normalize_keyword((string)($cols[0] ?? ''));
        if ($kw === '') continue;
        if ($i === 0 && in_array($kw, ['keyword','keywords','query','term'], true)) continue;
        if (isset($seen[$kw])) continue;
        $seen[$kw] = true;
        $rows[] = ['keyword'=>$kw,
            'volume_note'=>substr(trim((string)($cols[1] ?? '')),0,60),
            'position_note'=>substr(trim((string)($cols[2] ?? '')),0,60)];
        if (count($rows) >= 2000) break;
    }
    return $rows;
}
/** Gap = keywords at least one competitor has that own site lacks.
    $own: list of keywords. $competitors: label => list of keywords. */
function keyword_gap(array $own, array $competitors): array {
    $ownSet = [];
    foreach ($own as $k) $ownSet[normalize_keyword((string)$k)] = true;
    $byKw = [];
    foreach ($competitors as $label => $kws) {
        foreach ($kws as $k) {
            $n = normalize_keyword((string)$k);
            if ($n === '') continue;
            $byKw[$n][] = (string)$label;
        }
    }
    $gap = []; $shared = [];
    foreach ($byKw as $kw => $labels) {
        $labels = array_values(array_unique($labels));
        $row = ['keyword'=>$kw,'competitors'=>$labels,'competitor_count'=>count($labels)];
        if (isset($ownSet[$kw])) $shared[] = $row; else $gap[] = $row;
    }
    $sort = fn($a,$b) => ($b['competitor_count'] <=> $a['competitor_count']) ?: strcmp($a['keyword'],$b['keyword']);
    usort($gap,$sort); usort($shared,$sort);
    $ownUnique = [];
    foreach (array_keys($ownSet) as $kw) if (!isset($byKw[$kw])) $ownUnique[] = $kw;
    sort($ownUnique);
    return ['gap'=>$gap,'shared'=>$shared,'own_unique'=>$ownUnique,
        'own_count'=>count($ownSet),'competitor_keyword_count'=>count($byKw)];
}

/* ================= Projects / ownership / analysis runs ================= */

class AnalyzerException extends RuntimeException {}

function get_project_owned(PDO $pdo, int $projectId, int $ownerId, bool $isAdmin = false): ?array {
    $p = fetch_one($pdo,'SELECT * FROM projects WHERE id=?',[$projectId]);
    if (!$p) return null;
    if (!$isAdmin && (int)$p['owner_id'] !== $ownerId) return null;
    return $p;
}
function project_sites(PDO $pdo, int $projectId): array {
    return fetch_all($pdo,'SELECT * FROM target_sites WHERE project_id=? ORDER BY is_own DESC, label',[$projectId]);
}
function latest_snapshot(PDO $pdo, int $siteId): ?array {
    return fetch_one($pdo,'SELECT * FROM page_snapshots WHERE site_id=? ORDER BY created_at DESC, id DESC LIMIT 1',[$siteId]);
}
function previous_snapshot(PDO $pdo, array $snap): ?array {
    return fetch_one($pdo,'SELECT * FROM page_snapshots WHERE site_id=? AND id<>? AND (created_at<? OR (created_at=? AND id<?)) ORDER BY created_at DESC, id DESC LIMIT 1',
        [$snap['site_id'],$snap['id'],$snap['created_at'],$snap['created_at'],$snap['id']]);
}

function add_site(PDO $pdo, array $project, string $label, string $urlInput, bool $isOwn, string $notes = ''): array {
    $url = normalize_url($urlInput);
    if ($url === null) throw new AnalyzerException('Enter a valid public http(s) URL. Internal/local addresses are blocked.');
    // Reject internal IP literals at add time (localhost/.local names are
    // rejected in normalize_url). Hostname -> IP SSRF checks run at fetch
    // time in validate_public_url(), where every resolved IP must be public.
    $host = url_host($url);
    if (filter_var($host, FILTER_VALIDATE_IP) && is_blocked_ip($host))
        throw new AnalyzerException('Internal/private IP addresses are blocked.');
    $label = substr(trim($label),0,120);
    if ($label === '') $label = url_host($url);
    if (fetch_one($pdo,'SELECT id FROM target_sites WHERE project_id=? AND url=?',[$project['id'],$url]))
        throw new AnalyzerException('That URL is already in this project.');
    $count = fetch_one($pdo,'SELECT COUNT(*) AS c FROM target_sites WHERE project_id=?',[$project['id']]);
    if ((int)$count['c'] >= 12) throw new AnalyzerException('Project limit: 12 sites (own + competitors). Remove one first.');
    if ($isOwn) {
        // Exactly one own site: demote any previous own site.
        $pdo->prepare('UPDATE target_sites SET is_own=0 WHERE project_id=?')->execute([$project['id']]);
    }
    $pdo->prepare('INSERT INTO target_sites (project_id,label,url,host,is_own,notes,created_at) VALUES (?,?,?,?,?,?,?)')
        ->execute([$project['id'],$label,$url,url_host($url),$isOwn?1:0,substr($notes,0,300),fmt_utc(now_utc())]);
    return fetch_one($pdo,'SELECT * FROM target_sites WHERE id=?',[(int)$pdo->lastInsertId()]);
}

/** Run analysis for every site in a project. $fetcher injectable for tests:
    fn(string $url): array like fetch_public_page(). Default = real fetch. */
function run_analysis(PDO $pdo, array $project, ?int $ownerId, ?callable $fetcher = null): array {
    $sites = project_sites($pdo,(int)$project['id']);
    if (!$sites) throw new AnalyzerException('Add your site and at least one competitor before running analysis.');
    $fetcher = $fetcher ?? fn(string $u) => fetch_public_page($u);
    $now = fmt_utc(now_utc());
    $pdo->prepare('INSERT INTO analysis_runs (project_id,owner_id,status,started_at) VALUES (?,?,?,?)')
        ->execute([$project['id'],$ownerId,'running',$now]);
    $runId = (int)$pdo->lastInsertId();
    $okCount = 0; $failCount = 0;
    foreach ($sites as $site) {
        $res = $fetcher($site['url']);
        $created = fmt_utc(now_utc());
        if (empty($res['ok'])) {
            $failCount++;
            $pdo->prepare('INSERT INTO page_snapshots (run_id,site_id,project_id,source,url_final,http_status,ok,error,fetch_ms,bytes,created_at)
                           VALUES (?,?,?,?,?,?,0,?,?,?,?)')
                ->execute([$runId,$site['id'],$project['id'],'live',$res['final_url'] ?? $site['url'],
                    (int)($res['status'] ?? 0),substr((string)($res['error'] ?? 'Fetch failed.'),0,500),
                    (int)($res['fetch_ms'] ?? 0),(int)($res['bytes'] ?? 0),$created]);
            continue;
        }
        $okCount++;
        $headers = $res['headers'] ?? [];
        $m = analyze_html((string)$res['body'], (string)$res['final_url'], $headers);
        $scored = score_metrics($m, (int)($res['fetch_ms'] ?? 0));
        $keepHeaders = [];
        foreach (['server','content-type','x-powered-by','strict-transport-security','content-security-policy','cache-control'] as $h)
            if (isset($headers[$h])) $keepHeaders[$h] = substr((string)$headers[$h],0,200);
        $pdo->prepare('INSERT INTO page_snapshots (run_id,site_id,project_id,source,url_final,http_status,ok,error,title,meta_description,meta_keywords,canonical,lang,word_count,h1_count,h2_count,h3_count,headings_json,internal_links,external_links,images_total,images_alt,scripts,stylesheets,schema_types_json,tech_hints_json,headers_json,content_hash,fetch_ms,bytes,score,score_json,findings_json,created_at)
                       VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$runId,$site['id'],$project['id'],'live',$res['final_url'],(int)$res['status'],'',
                substr($m['title'],0,500),substr($m['meta_description'],0,1000),substr($m['meta_keywords'],0,500),
                substr($m['canonical'],0,500),$m['lang'],$m['word_count'],$m['h1_count'],$m['h2_count'],$m['h3_count'],
                json_encode($m['headings']),$m['internal_links'],$m['external_links'],$m['images_total'],$m['images_alt'],
                $m['scripts'],$m['stylesheets'],json_encode($m['schema_types']),json_encode($m['tech_hints']),
                json_encode($keepHeaders),hash('sha256',(string)$res['body']),
                (int)($res['fetch_ms'] ?? 0),(int)($res['bytes'] ?? strlen((string)$res['body'])),
                $scored['score'],json_encode($scored['breakdown']),json_encode(findings_for($m)),$created]);
    }
    $status = $failCount === 0 ? 'completed' : ($okCount === 0 ? 'failed' : 'partial');
    $detail = "$okCount site(s) analyzed, $failCount failed.";
    $pdo->prepare('UPDATE analysis_runs SET status=?,detail=?,finished_at=? WHERE id=?')
        ->execute([$status,$detail,fmt_utc(now_utc()),$runId]);
    audit($pdo, $ownerId ? 'user:' . $ownerId : 'cron', 'analysis_run', "Project {$project['id']}: $detail");
    return fetch_one($pdo,'SELECT * FROM analysis_runs WHERE id=?',[$runId]);
}

function import_keywords(PDO $pdo, array $site, array $rows, string $source = 'csv'): int {
    $added = 0;
    $driver = $pdo->getAttribute(PDO::ATTR_DRIVER_NAME);
    foreach ($rows as $r) {
        $kw = normalize_keyword($r['keyword'] ?? '');
        if ($kw === '') continue;
        if ($driver === 'mysql') {
            $st = $pdo->prepare('INSERT IGNORE INTO site_keywords (site_id,project_id,keyword,volume_note,position_note,source,created_at) VALUES (?,?,?,?,?,?,?)');
        } else {
            $st = $pdo->prepare('INSERT OR IGNORE INTO site_keywords (site_id,project_id,keyword,volume_note,position_note,source,created_at) VALUES (?,?,?,?,?,?,?)');
        }
        $st->execute([$site['id'],$site['project_id'],$kw,substr($r['volume_note'] ?? '',0,60),
            substr($r['position_note'] ?? '',0,60),$source,fmt_utc(now_utc())]);
        $added += $st->rowCount();
    }
    return $added;
}
function project_keywords(PDO $pdo, int $projectId): array {
    return fetch_all($pdo,'SELECT k.*, s.label AS site_label, s.is_own FROM site_keywords k
        JOIN target_sites s ON s.id=k.site_id WHERE k.project_id=? ORDER BY s.is_own DESC, k.keyword',[$projectId]);
}
function gap_for_project(PDO $pdo, int $projectId): array {
    $sites = project_sites($pdo,$projectId);
    $own = []; $competitors = [];
    foreach ($sites as $s) {
        $kws = array_column(fetch_all($pdo,'SELECT keyword FROM site_keywords WHERE site_id=?',[$s['id']]),'keyword');
        if ((int)$s['is_own'] === 1) $own = $kws; else $competitors[$s['label']] = $kws;
    }
    return keyword_gap($own,$competitors);
}

/** CSV cell with formula-injection guard. */
function csv_cell($v): string {
    $s = (string)($v ?? '');
    if ($s !== '' && in_array($s[0], ['=','+','-','@',"\t","\r"], true)) $s = "'" . $s;
    return '"' . str_replace('"','""',$s) . '"';
}
function to_csv(array $rows): string {
    $out = '';
    foreach ($rows as $row) $out .= implode(',', array_map('csv_cell',$row)) . "\r\n";
    return $out;
}

/** Cron: prune rate limits, fail stale runs, re-analyze due projects
    (only those the owner opted in via auto_reanalyze_days > 0). */
function run_cron(PDO $pdo, ?callable $fetcher = null): array {
    $now = fmt_utc(now_utc());
    $pdo->prepare('DELETE FROM rate_limits WHERE created_at < ?')
        ->execute([fmt_utc(now_utc()->modify('-2 days'))]);
    $stale = $pdo->prepare("UPDATE analysis_runs SET status='failed',detail='Marked failed: run did not finish within 1 hour.',finished_at=?
        WHERE status='running' AND started_at < ?");
    $stale->execute([$now, fmt_utc(now_utc()->modify('-1 hour'))]);
    $due = fetch_all($pdo,"SELECT * FROM projects WHERE status='active' AND auto_reanalyze_days>0");
    $rerun = 0;
    foreach ($due as $p) {
        $last = fetch_one($pdo,'SELECT MAX(started_at) AS m FROM analysis_runs WHERE project_id=?',[$p['id']]);
        $threshold = fmt_utc(now_utc()->modify('-' . (int)$p['auto_reanalyze_days'] . ' days'));
        if (!$last['m'] || $last['m'] < $threshold) {
            try { run_analysis($pdo,$p,null,$fetcher); $rerun++; } catch (Throwable) { /* logged via run row/audit */ }
        }
    }
    return ['stale_runs_failed'=>$stale->rowCount(),'projects_reanalyzed'=>$rerun];
}

/* ================= Demo seed (labelled sample) ================= */

function seed_demo(PDO $pdo): void {
    $now = fmt_utc(now_utc());
    foreach (['app_name'=>'Competitor Website Analyzer','timezone'=>'Asia/Kolkata','currency'=>'INR',
              'contact_email'=>'','sample_data'=>'1'] as $k=>$v) set_setting($pdo,$k,$v);
    $ins = function (string $sql, array $p) use ($pdo) { $pdo->prepare($sql)->execute($p); return (int)$pdo->lastInsertId(); };
    $adminId = $ins('INSERT INTO users (name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)',
        ['Demo Admin','admin@example.com',password_hash('Admin@12345',PASSWORD_DEFAULT),'admin',$now]);
    $userId = $ins('INSERT INTO users (name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)',
        ['Demo User','user@example.com',password_hash('User@12345',PASSWORD_DEFAULT),'user',$now]);
    $projectId = $ins('INSERT INTO projects (owner_id,name,description,status,created_at,updated_at) VALUES (?,?,?,?,?,?)',
        [$userId,'Sample comparison (Sample)','Fictional sample project with sample snapshots — run a live analysis to replace them with real fetched data.','active',$now,$now]);
    // Sample sites use reserved example.* domains; seeded snapshots below are
    // SAMPLE data (source=sample), not live fetches of those pages.
    $ownId = $ins('INSERT INTO target_sites (project_id,label,url,host,is_own,notes,created_at) VALUES (?,?,?,?,?,?,?)',
        [$projectId,'Our site (Sample)','https://example.com/','example.com',1,'Sample own site',$now]);
    $c1 = $ins('INSERT INTO target_sites (project_id,label,url,host,is_own,notes,created_at) VALUES (?,?,?,?,?,?,?)',
        [$projectId,'Competitor A (Sample)','https://example.org/','example.org',0,'Sample competitor',$now]);
    $c2 = $ins('INSERT INTO target_sites (project_id,label,url,host,is_own,notes,created_at) VALUES (?,?,?,?,?,?,?)',
        [$projectId,'Competitor B (Sample)','https://example.net/','example.net',0,'Sample competitor',$now]);
    $runId = $ins('INSERT INTO analysis_runs (project_id,owner_id,status,detail,started_at,finished_at) VALUES (?,?,?,?,?,?)',
        [$projectId,$userId,'completed','Sample seed run (not a live fetch).',$now,$now]);
    $older = fmt_utc(now_utc()->modify('-7 days'));
    $sampleSnap = function (int $siteId, string $url, array $m, string $when) use ($pdo,$runId,$projectId) {
        $scored = score_metrics($m);
        $pdo->prepare('INSERT INTO page_snapshots (run_id,site_id,project_id,source,url_final,http_status,ok,error,title,meta_description,meta_keywords,canonical,lang,word_count,h1_count,h2_count,h3_count,headings_json,internal_links,external_links,images_total,images_alt,scripts,stylesheets,schema_types_json,tech_hints_json,headers_json,content_hash,fetch_ms,bytes,score,score_json,findings_json,created_at)
                       VALUES (?,?,?,?,?,200,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)')
            ->execute([$runId,$siteId,$projectId,'sample',$url,'',
                $m['title'],$m['meta_description'],'',$url,'en',$m['word_count'],$m['h1_count'],$m['h2_count'],$m['h3_count'],
                json_encode($m['headings']),$m['internal_links'],$m['external_links'],$m['images_total'],$m['images_alt'],
                $m['scripts'],$m['stylesheets'],json_encode($m['schema_types']),json_encode($m['tech_hints']),
                json_encode(['server'=>'sample']),hash('sha256',$url.$when.$m['title']),420,48000,
                $scored['score'],json_encode($scored['breakdown']),
                json_encode(array_merge(['SAMPLE snapshot — not a live fetch. Run analysis for real data.'],findings_for($m))),$when]);
    };
    $mk = fn(array $over) => array_merge([
        'title'=>'Sample title for demonstration purposes only','title_len'=>45,
        'meta_description'=>'Sample meta description used only to demonstrate the comparison table and scorecard layout.',
        'canonical'=>'https://example.com/','viewport'=>'width=device-width','https'=>true,
        'word_count'=>650,'h1_count'=>1,'h2_count'=>4,'h3_count'=>3,
        'headings'=>[['level'=>1,'text'=>'Sample main heading'],['level'=>2,'text'=>'Sample section']],
        'internal_links'=>24,'external_links'=>6,'images_total'=>8,'images_alt'=>6,
        'scripts'=>5,'stylesheets'=>2,'schema_types'=>['Organization'],
        'tech_hints'=>[['name'=>'Sample tech hint','evidence'=>'Seeded sample data']],
    ], $over);
    // Older + newer sample snapshot per site so change detection is visible.
    $sampleSnap($ownId,'https://example.com/',$mk(['word_count'=>420,'internal_links'=>12,
        'title'=>'Our sample site — older title']),$older);
    $sampleSnap($ownId,'https://example.com/',$mk([]),$now);
    $sampleSnap($c1,'https://example.org/',$mk(['word_count'=>1100,'h2_count'=>7,'internal_links'=>41,
        'images_total'=>14,'images_alt'=>13,'schema_types'=>['Organization','FAQPage'],
        'title'=>'Competitor A sample — richer content page']),$now);
    $sampleSnap($c2,'https://example.net/',$mk(['word_count'=>180,'h1_count'=>2,'h2_count'=>1,
        'meta_description'=>'','internal_links'=>3,'images_total'=>4,'images_alt'=>1,
        'schema_types'=>[],'canonical'=>'','title'=>'Competitor B']),$now);
    $kw = function (int $siteId, array $words) use ($pdo,$projectId,$now) {
        foreach ($words as $w) $pdo->prepare('INSERT INTO site_keywords (site_id,project_id,keyword,source,created_at) VALUES (?,?,?,?,?)')
            ->execute([$siteId,$projectId,$w,'sample',$now]);
    };
    $kw($ownId,['sample service','best sample service','sample pricing']);
    $kw($c1,['sample service','sample service near me','sample service reviews','how to choose a sample service']);
    $kw($c2,['sample pricing','cheap sample service','sample service reviews']);
    audit($pdo,'system','seed_demo','Sample project seeded (labelled sample).');
}
