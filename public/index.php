<?php
declare(strict_types=1);
require dirname(__DIR__) . '/app/lib.php';

session_set_cookie_params(['httponly'=>true,'samesite'=>'Lax',
    'secure'=> (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')]);
session_start();
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Referrer-Policy: same-origin');
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:");

$pdo = db();
$route = $_GET['r'] ?? 'home';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$ip = $_SERVER['REMOTE_ADDR'] ?? 'cli';

function csrf_token(): string {
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}
function csrf_field(): string { return '<input type="hidden" name="csrf" value="' . e(csrf_token()) . '">'; }
function check_csrf(): void {
    if (!hash_equals(csrf_token(), $_POST['csrf'] ?? '')) { http_response_code(419); exit('Invalid CSRF token. Go back and retry.'); }
}
function flash(string $msg, string $type = 'ok'): void { $_SESSION['flash'][] = [$type,$msg]; }
function redirect(string $r, array $q = []): never {
    header('Location: index.php?r=' . $r . ($q ? '&' . http_build_query($q) : '')); exit;
}
function current_user(PDO $pdo): ?array {
    if (empty($_SESSION['uid'])) return null;
    $u = fetch_one($pdo,'SELECT id,name,email,role,is_active FROM users WHERE id=?',[(int)$_SESSION['uid']]);
    return ($u && (int)$u['is_active'] === 1) ? $u : null;
}
$user = current_user($pdo);
function require_login(?array $user): array { if (!$user) redirect('login'); return $user; }
function require_admin(?array $user): array {
    if (!$user) redirect('login');
    if ($user['role'] !== 'admin') { http_response_code(403); exit('Forbidden: admin only.'); }
    return $user;
}
function app_name(PDO $pdo): string { return setting($pdo,'app_name','Competitor Website Analyzer'); }
function tz(PDO $pdo): string { $t = setting($pdo,'timezone','Asia/Kolkata'); return valid_tz($t) ? $t : 'UTC'; }

function layout(PDO $pdo, ?array $user, string $title, string $body): void {
    $nav = '<a href="index.php">Home</a><a href="index.php?r=pricing">Pricing</a>'
         . '<a href="index.php?r=faq">FAQ</a><a href="index.php?r=integrations">Integrations</a>';
    if ($user) {
        $nav .= '<a href="index.php?r=dashboard">Dashboard</a><a href="index.php?r=projects">Projects</a>'
              . '<a href="index.php?r=profile">Profile</a>';
        if ($user['role'] === 'admin') $nav .= '<a href="index.php?r=admin">Admin</a>';
        $nav .= '<span class="who">' . e($user['name']) . ' (' . e($user['role']) . ')</span>'
              . '<form method="post" action="index.php?r=logout" class="inline">' . csrf_field()
              . '<button class="linkbtn">Log out</button></form>';
    } else {
        $nav .= '<a href="index.php?r=login">Log in</a><a class="btn small" href="index.php?r=register">Register</a>';
    }
    $flashes = '';
    foreach ($_SESSION['flash'] ?? [] as [$t,$m]) $flashes .= '<div class="flash ' . e($t) . '">' . e($m) . '</div>';
    $_SESSION['flash'] = [];
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
       . '<meta name="viewport" content="width=device-width,initial-scale=1">'
       . '<title>' . e($title) . ' — ' . e(app_name($pdo)) . '</title>'
       . '<meta name="description" content="Compare public website metadata, content structure and on-page signals side by side, with evidence and scorecards.">'
       . '<link rel="stylesheet" href="assets/style.css"></head><body>'
       . '<header><a class="brand" href="index.php">' . e(app_name($pdo)) . '</a><nav>' . $nav . '</nav></header><main>'
       . (is_demo() ? '<div class="banner">DEMO MODE (SQLite fallback, sample data &amp; sample pricing). '
                . 'Production uses MySQL — run <a href="install.php">install.php</a>. '
                . 'Traffic / keyword / backlink APIs, payments and email are <strong>NOT connected</strong> — '
                . 'no traffic numbers are invented.</div>' : '')
       . $flashes . $body
       . '</main><footer><a href="index.php?r=privacy">Privacy</a> · <a href="index.php?r=terms">Terms</a> · '
       . '<a href="index.php?r=contact">Contact</a><br><small>Only public pages are fetched, politely and with SSRF safeguards. '
       . 'Times in ' . e(tz($pdo)) . '.</small></footer>'
       . '<script src="assets/app.js" defer></script></body></html>';
}
function pager(int $page, int $pages, string $route, array $q): string {
    if ($pages < 2) return '';
    $h = '<div class="pager">';
    for ($i = 1; $i <= $pages; $i++) {
        $qq = array_merge($q,['page'=>$i]);
        $h .= $i === $page ? '<strong>' . $i . '</strong>'
            : '<a href="index.php?r=' . e($route) . '&' . e(http_build_query($qq)) . '">' . $i . '</a>';
    }
    return $h . '</div>';
}
function score_badge(int $score): string {
    $cls = $score >= 75 ? 'good' : ($score >= 50 ? 'mid' : 'bad');
    return '<span class="score ' . $cls . '">' . $score . '/100</span>';
}
function not_connected_box(): string {
    return '<div class="card warnbox"><h3>Not connected</h3><ul>'
        . '<li><strong>Traffic / keyword / backlink data APIs: not connected.</strong> No visitor, ranking or backlink '
        . 'numbers are shown or invented. Keyword gap below uses only keyword lists you enter/import.</li>'
        . '<li><strong>Payments: not connected.</strong> Pricing shown is sample pricing; nothing is charged.</li>'
        . '<li><strong>Email: not connected.</strong> No verification/reset/alert emails are sent.</li></ul>'
        . '<p><a href="index.php?r=integrations">Integration status &amp; setup notes</a></p></div>';
}

/* ---------------- Public pages ---------------- */
function page_home(PDO $pdo, ?array $user): void {
    $body = '<section class="hero"><h1>Compare competitor websites, with evidence</h1>'
        . '<p>Add your site and competitor sites, fetch their public pages, and get a side-by-side report: '
        . 'titles, meta, headings, word count, links, schema, tech hints, an explainable scorecard, '
        . 'keyword content gaps, and change detection between snapshots.</p>'
        . '<form method="post" action="index.php?r=quick" class="quickform">' . csrf_field()
        . '<label>Quick check one public URL (no account, not saved) '
        . '<input name="url" placeholder="https://example.com" required></label>'
        . '<button class="btn">Analyze page</button></form>'
        . '<p><small>Internal/private addresses are blocked. One polite fetch, max 1.5 MB.</small></p></section>'
        . '<div class="grid">'
        . '<article class="card"><h3>Side-by-side comparison</h3><p>Identical metric definitions for every site, '
        . 'from the actual fetched HTML and response headers.</p></article>'
        . '<article class="card"><h3>Content-gap keywords</h3><p>Enter or CSV-import keyword sets per competitor; '
        . 'gap = keywords competitors cover that your site does not.</p></article>'
        . '<article class="card"><h3>Snapshot history</h3><p>Every run is stored. See what changed since the '
        . 'previous snapshot: title, headings, score, schema and more.</p></article>'
        . '<article class="card"><h3>Honest data</h3><p>Traffic/backlink estimates need a licensed API and are '
        . '<strong>not connected</strong> — we never fake those numbers.</p></article></div>'
        . '<p><a class="btn" href="index.php?r=register">Create free account</a> '
        . '<a class="btn ghost" href="index.php?r=pricing">See sample pricing</a></p>';
    layout($pdo,$user,'Home',$body);
}
function post_quick(PDO $pdo, ?array $user, string $ip): void {
    check_csrf();
    if (!rate_limit_ok($pdo,'quick',$ip,20)) { flash('Too many quick checks. Please wait and try again.','err'); redirect('home'); }
    $url = trim($_POST['url'] ?? '');
    $res = fetch_public_page($url);
    if (empty($res['ok'])) {
        layout($pdo,$user,'Quick check','<h1>Quick check</h1><div class="flash err">'
            . e($res['error']) . '</div><p><a href="index.php">← Back</a></p>');
        return;
    }
    $m = analyze_html($res['body'], $res['final_url'], $res['headers']);
    $scored = score_metrics($m, (int)$res['fetch_ms']);
    $body = '<h1>Quick check: ' . e(url_host($res['final_url'])) . '</h1>'
        . '<p>Fetched <strong>' . e($res['final_url']) . '</strong> · HTTP ' . (int)$res['status']
        . ' · ' . (int)$res['fetch_ms'] . ' ms · ' . number_format((int)$res['bytes']) . ' bytes · Score '
        . score_badge($scored['score']) . '</p>'
        . metrics_table($m) . scorecard_html($scored) . findings_html(findings_for($m))
        . '<p><a class="btn" href="index.php?r=register">Save comparisons with an account</a></p>';
    layout($pdo,$user,'Quick check',$body);
}
function metrics_table(array $m): string {
    $rows = [
        ['Title', $m['title'] ?: '—'], ['Title length', (string)($m['title_len'] ?? mb_strlen($m['title'] ?? ''))],
        ['Meta description', $m['meta_description'] ?: '—'],
        ['Canonical', $m['canonical'] ?: '—'], ['Language', $m['lang'] ?: '—'],
        ['Visible words', number_format((int)$m['word_count'])],
        ['Headings H1/H2/H3', $m['h1_count'] . ' / ' . $m['h2_count'] . ' / ' . $m['h3_count']],
        ['Internal / external links', $m['internal_links'] . ' / ' . $m['external_links']],
        ['Images (with alt)', $m['images_total'] . ' (' . $m['images_alt'] . ')'],
        ['External scripts / stylesheets', $m['scripts'] . ' / ' . $m['stylesheets']],
        ['Schema types', $m['schema_types'] ? implode(', ',$m['schema_types']) : '—'],
        ['Tech hints', $m['tech_hints'] ? implode(', ',array_map(fn($t)=>$t['name'],$m['tech_hints'])) : '—'],
    ];
    $h = '<div class="tablewrap"><table><tbody>';
    foreach ($rows as [$k,$v]) $h .= '<tr><th>' . e($k) . '</th><td>' . e($v) . '</td></tr>';
    return $h . '</tbody></table></div>';
}
function scorecard_html(array $scored): string {
    $h = '<h3>Scorecard ' . score_badge((int)$scored['score']) . '</h3>'
       . '<div class="tablewrap"><table><thead><tr><th>Signal</th><th>Points</th><th>Evidence</th></tr></thead><tbody>';
    foreach ($scored['breakdown'] as $r) {
        $h .= '<tr><td>' . e($r['label']) . '</td><td>' . (int)$r['points'] . '/' . (int)$r['max']
            . '</td><td>' . e($r['note']) . '</td></tr>';
    }
    return $h . '</tbody></table></div><small>Same definitions for every site; heuristics over one fetched page, not a ranking guarantee.</small>';
}
function findings_html(array $findings): string {
    $h = '<h3>Findings</h3><ul>';
    foreach ($findings as $f) $h .= '<li>' . e($f) . '</li>';
    return $h . '</ul>';
}
function page_static(PDO $pdo, ?array $user, string $which): void {
    $cur = setting($pdo,'currency','INR');
    $pages = [
      'pricing' => ['Pricing','<h1>Pricing <span class="tag">sample pricing</span></h1>'
        . '<p>These are <strong>sample prices</strong> for demonstration. '
        . '<strong>No payment gateway is connected</strong>, so nothing can be purchased or charged yet.</p>'
        . '<div class="grid">'
        . '<article class="card"><h3>Free (Sample)</h3><p><strong>' . e($cur) . ' 0</strong></p><ul><li>Quick check</li><li>2 projects</li><li>Manual re-analysis</li></ul></article>'
        . '<article class="card"><h3>Starter (Sample)</h3><p><strong>' . e($cur) . ' 999/mo</strong></p><ul><li>Unlimited projects (sample)</li><li>Scheduled re-analysis via cron</li><li>CSV exports</li></ul></article>'
        . '<article class="card"><h3>Business (Sample)</h3><p><strong>' . e($cur) . ' 2,499/mo</strong></p><ul><li>Client reports (sample)</li><li>Licensed data API add-on when connected</li></ul></article></div>'],
      'faq' => ['FAQ','<h1>FAQ</h1>'
        . '<h3>What exactly is fetched?</h3><p>One public page per site (the URL you enter), politely, with timeouts and a 1.5 MB cap. '
        . 'Private/reserved/internal addresses and redirects to them are blocked.</p>'
        . '<h3>Do you show traffic or backlinks?</h3><p>No. Those need a licensed third-party API, which is '
        . '<strong>not connected</strong>. We do not invent estimates.</p>'
        . '<h3>Where do keywords come from?</h3><p>Only from lists you enter or CSV-import per site. '
        . 'Gap = competitor has it, your site does not.</p>'
        . '<h3>What does the score mean?</h3><p>An explainable on-page heuristic (title, meta, headings, content depth, '
        . 'links, alt text, canonical, viewport, schema, HTTPS) with identical definitions for every site.</p>'],
      'integrations' => ['Integrations','<h1>Integrations</h1>' . not_connected_box()
        . '<div class="card"><h3>To connect later (owner)</h3><ol>'
        . '<li>Licensed traffic/keyword/backlink API: add server-side API key in config, respect provider terms/rate limits, label every estimate with source + date.</li>'
        . '<li>Payments: hosted checkout from an authorized gateway + verified signed webhooks before activating plans.</li>'
        . '<li>Email: SMTP/provider credentials server-side for verification, reset and change alerts.</li></ol></div>'],
      'privacy' => ['Privacy','<h1>Privacy policy</h1><p><em>Placeholder — owner must review and replace before go-live.</em></p>'
        . '<p>We store your account details, projects, fetched public-page metadata and keyword lists you provide.</p>'],
      'terms' => ['Terms','<h1>Terms</h1><p><em>Placeholder — owner must review and replace before go-live.</em></p>'
        . '<p>Only analyze public pages you are entitled to review; respect target sites\' terms and robots guidance.</p>'],
      'contact' => ['Contact','<h1>Contact</h1><p>' . (setting($pdo,'contact_email')
            ? 'Email: ' . e(setting($pdo,'contact_email')) : 'Contact details not configured yet (Admin → Settings).') . '</p>'],
    ];
    [$t,$b] = $pages[$which]; layout($pdo,$user,$t,$b);
}

/* ---------------- Auth ---------------- */
function page_auth(PDO $pdo, ?array $user, string $which): void {
    if ($user) redirect('dashboard');
    $isLogin = $which === 'login';
    $body = '<h1>' . ($isLogin ? 'Log in' : 'Register') . '</h1>'
        . '<form method="post" action="index.php?r=' . $which . '" class="card narrow">' . csrf_field()
        . ($isLogin ? '' : '<label>Name <input name="name" required maxlength="120"></label>')
        . '<label>Email <input type="email" name="email" required></label>'
        . '<label>Password' . ($isLogin ? '' : ' (10+ characters)') . ' <input type="password" name="password" required'
        . ($isLogin ? '' : ' minlength="10"') . '></label>'
        . '<button class="btn">' . ($isLogin ? 'Log in' : 'Create account') . '</button>'
        . ($isLogin && is_demo() ? '<p><small>Demo: admin@example.com / Admin@12345 · user@example.com / User@12345</small></p>' : '')
        . '<p><small>No email verification/reset yet — email provider is not connected. Admin can reset passwords.</small></p></form>';
    layout($pdo,$user,$isLogin ? 'Log in' : 'Register',$body);
}
function post_auth(PDO $pdo, string $which, string $ip): void {
    check_csrf();
    if (!rate_limit_ok($pdo,$which,$ip,20)) { flash('Too many attempts. Please wait and try again.','err'); redirect($which); }
    $email = strtolower(trim($_POST['email'] ?? ''));
    $pass = $_POST['password'] ?? '';
    if ($which === 'register') {
        $name = substr(trim($_POST['name'] ?? ''),0,120);
        if ($name === '' || !filter_var($email,FILTER_VALIDATE_EMAIL) || strlen($pass) < 10) {
            flash('Enter your name, a valid email and a 10+ character password.','err'); redirect('register');
        }
        if (fetch_one($pdo,'SELECT id FROM users WHERE email=?',[$email])) {
            flash('An account with that email already exists. Log in instead.','err'); redirect('register');
        }
        $pdo->prepare('INSERT INTO users (name,email,password_hash,role,created_at) VALUES (?,?,?,?,?)')
            ->execute([$name,$email,password_hash($pass,PASSWORD_DEFAULT),'user',fmt_utc(now_utc())]);
        $_SESSION['uid'] = (int)$pdo->lastInsertId();
        session_regenerate_id(true);
        audit($pdo,$email,'register');
        flash('Welcome! Create your first comparison project.');
        redirect('projects');
    }
    $u = fetch_one($pdo,'SELECT * FROM users WHERE email=?',[$email]);
    if (!$u || (int)$u['is_active'] !== 1 || !password_verify($pass,$u['password_hash'])) {
        flash('Invalid email or password.','err'); redirect('login');
    }
    $_SESSION['uid'] = (int)$u['id'];
    session_regenerate_id(true);
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
    audit($pdo,$email,'login');
    redirect('dashboard');
}

/* ---------------- Dashboard / projects ---------------- */
function page_dashboard(PDO $pdo, array $user): void {
    $isAdmin = $user['role'] === 'admin';
    $scope = $isAdmin ? '' : 'WHERE owner_id=' . (int)$user['id'];
    $projects = fetch_one($pdo,"SELECT COUNT(*) AS c FROM projects $scope")['c'];
    $sites = fetch_one($pdo,'SELECT COUNT(*) AS c FROM target_sites s JOIN projects p ON p.id=s.project_id '
        . ($isAdmin ? '' : 'WHERE p.owner_id=' . (int)$user['id']))['c'];
    $runs = fetch_one($pdo,'SELECT COUNT(*) AS c FROM analysis_runs r JOIN projects p ON p.id=r.project_id '
        . ($isAdmin ? '' : 'WHERE p.owner_id=' . (int)$user['id']))['c'];
    $snaps = fetch_one($pdo,'SELECT COUNT(*) AS c FROM page_snapshots sn JOIN projects p ON p.id=sn.project_id '
        . ($isAdmin ? '' : 'WHERE p.owner_id=' . (int)$user['id']))['c'];
    $recent = fetch_all($pdo,'SELECT p.*, (SELECT COUNT(*) FROM target_sites s WHERE s.project_id=p.id) AS site_count
        FROM projects p ' . ($isAdmin ? '' : 'WHERE p.owner_id=' . (int)$user['id'])
        . ' ORDER BY p.updated_at DESC LIMIT 6');
    $cards = '';
    foreach ($recent as $p) $cards .= project_card($pdo,$p);
    $body = '<h1>Dashboard</h1><div class="grid stats">'
        . '<div class="card"><strong>' . (int)$projects . '</strong>Projects</div>'
        . '<div class="card"><strong>' . (int)$sites . '</strong>Sites tracked</div>'
        . '<div class="card"><strong>' . (int)$runs . '</strong>Analysis runs</div>'
        . '<div class="card"><strong>' . (int)$snaps . '</strong>Snapshots stored</div></div>'
        . '<p><a class="btn" href="index.php?r=project_new">New project</a> '
        . '<a class="btn ghost" href="index.php?r=projects">All projects</a></p>'
        . '<h2>Recent projects</h2><div class="grid">' . ($cards ?: '<p>No projects yet.</p>') . '</div>'
        . not_connected_box();
    layout($pdo,$user,'Dashboard',$body);
}
function project_card(PDO $pdo, array $p): string {
    return '<article class="card"><h3><a href="index.php?r=project&id=' . (int)$p['id'] . '">'
        . e($p['name']) . '</a></h3><p>' . e($p['description'] ?: '—') . '</p>'
        . '<p><span class="tag">' . e($p['status']) . '</span> · ' . (int)($p['site_count'] ?? 0)
        . ' site(s) · updated ' . e(display_dt($p['updated_at'],tz($pdo))) . '</p></article>';
}
function page_projects(PDO $pdo, array $user): void {
    $q = trim($_GET['q'] ?? '');
    $status = $_GET['status'] ?? '';
    $page = max(1,(int)($_GET['page'] ?? 1)); $per = 12;
    $where = []; $params = [];
    if ($user['role'] !== 'admin') { $where[] = 'p.owner_id=?'; $params[] = $user['id']; }
    if ($q !== '') { $where[] = '(p.name LIKE ? OR p.description LIKE ?)'; $params[] = "%$q%"; $params[] = "%$q%"; }
    if (in_array($status,['active','archived'],true)) { $where[] = 'p.status=?'; $params[] = $status; }
    $whereSql = $where ? 'WHERE ' . implode(' AND ',$where) : '';
    $total = (int)fetch_one($pdo,"SELECT COUNT(*) AS c FROM projects p $whereSql",$params)['c'];
    $pages = max(1,(int)ceil($total/$per));
    $rows = fetch_all($pdo,"SELECT p.*, (SELECT COUNT(*) FROM target_sites s WHERE s.project_id=p.id) AS site_count
        FROM projects p $whereSql ORDER BY p.updated_at DESC LIMIT $per OFFSET " . (($page-1)*$per),$params);
    $cards = ''; foreach ($rows as $p) $cards .= project_card($pdo,$p);
    $body = '<h1>Projects</h1><p><a class="btn" href="index.php?r=project_new">New project</a></p>'
        . '<form method="get" class="filters"><input type="hidden" name="r" value="projects">'
        . '<label>Search <input name="q" value="' . e($q) . '"></label>'
        . '<label>Status <select name="status"><option value="">All</option>'
        . '<option value="active"' . ($status==='active'?' selected':'') . '>active</option>'
        . '<option value="archived"' . ($status==='archived'?' selected':'') . '>archived</option></select></label>'
        . '<button class="btn small">Filter</button></form>'
        . '<div class="grid">' . ($cards ?: '<p>No projects match.</p>') . '</div>'
        . pager($page,$pages,'projects',['q'=>$q,'status'=>$status]);
    layout($pdo,$user,'Projects',$body);
}
function page_project_new(PDO $pdo, array $user): void {
    $body = '<h1>New comparison project</h1>'
        . '<form method="post" action="index.php?r=project_create" class="card">' . csrf_field()
        . '<label>Project name <input name="name" required maxlength="160" placeholder="e.g. Q3 competitor review"></label>'
        . '<label>Description <textarea name="description" rows="2"></textarea></label>'
        . '<fieldset><legend>Your site</legend>'
        . '<label>Label <input name="own_label" placeholder="Our site"></label>'
        . '<label>URL <input name="own_url" required placeholder="https://yoursite.com"></label></fieldset>'
        . '<fieldset><legend>Competitors (one URL per line, optional label | URL)</legend>'
        . '<label>Competitor URLs <textarea name="competitors" rows="4" placeholder="Rival A | https://rival-a.com&#10;https://rival-b.com"></textarea></label></fieldset>'
        . '<button class="btn">Create project</button></form>';
    layout($pdo,$user,'New project',$body);
}
function post_project_create(PDO $pdo, array $user): void {
    check_csrf();
    $name = substr(trim($_POST['name'] ?? ''),0,160);
    if ($name === '') { flash('Project name is required.','err'); redirect('project_new'); }
    $now = fmt_utc(now_utc());
    $pdo->prepare('INSERT INTO projects (owner_id,name,description,status,created_at,updated_at) VALUES (?,?,?,?,?,?)')
        ->execute([$user['id'],$name,substr(trim($_POST['description'] ?? ''),0,1000),'active',$now,$now]);
    $project = fetch_one($pdo,'SELECT * FROM projects WHERE id=?',[(int)$pdo->lastInsertId()]);
    $errors = [];
    try { add_site($pdo,$project,trim($_POST['own_label'] ?? '') ?: 'Our site',trim($_POST['own_url'] ?? ''),true); }
    catch (AnalyzerException $ex) { $errors[] = 'Own site: ' . $ex->getMessage(); }
    foreach (preg_split('/\r\n|\r|\n/', trim($_POST['competitors'] ?? '')) ?: [] as $line) {
        $line = trim($line); if ($line === '') continue;
        $label = ''; $url = $line;
        if (str_contains($line,'|')) { [$label,$url] = array_map('trim',explode('|',$line,2)); }
        try { add_site($pdo,$project,$label,$url,false); }
        catch (AnalyzerException $ex) { $errors[] = "$url: " . $ex->getMessage(); }
    }
    audit($pdo,$user['email'],'project_create',$name);
    flash($errors ? 'Project created with warnings: ' . implode(' ', $errors) : 'Project created. Run analysis to fetch live data.',
        $errors ? 'err' : 'ok');
    redirect('project',['id'=>$project['id']]);
}
function owned_project_or_404(PDO $pdo, array $user, int $id): array {
    $p = get_project_owned($pdo,$id,(int)$user['id'],$user['role'] === 'admin');
    if (!$p) { http_response_code(404); layout($pdo,$user,'Not found','<h1>Project not found</h1><p>It may not exist, or it belongs to another account.</p>'); exit; }
    return $p;
}

/* ---------------- Project detail ---------------- */
function comparison_table(PDO $pdo, array $sites): string {
    $snaps = [];
    foreach ($sites as $s) $snaps[$s['id']] = latest_snapshot($pdo,(int)$s['id']);
    $head = '<tr><th>Metric</th>';
    foreach ($sites as $s) {
        $snap = $snaps[$s['id']];
        $head .= '<th>' . e($s['label']) . ((int)$s['is_own'] ? ' <span class="tag own">you</span>' : '')
            . '<br><small>' . e($s['host']) . '</small>'
            . ($snap ? '<br><small>' . e($snap['source']) . ' · ' . e(display_dt($snap['created_at'],tz($pdo))) . '</small>' : '')
            . '</th>';
    }
    $head .= '</tr>';
    $defs = [
        ['Score (/100)', fn($m,$s) => (int)$s['score'], true],
        ['HTTP status', fn($m,$s) => (int)$s['http_status'], false],
        ['Fetch time (ms)', fn($m,$s) => (int)$s['fetch_ms'], false],
        ['Title', fn($m,$s) => $m['title'] ?: '—', false],
        ['Meta description', fn($m,$s) => $m['meta_description'] ?: '—', false],
        ['Visible words', fn($m,$s) => (int)$m['word_count'], true],
        ['H1 / H2 / H3', fn($m,$s) => $m['h1_count'].' / '.$m['h2_count'].' / '.$m['h3_count'], false],
        ['Internal links', fn($m,$s) => (int)$m['internal_links'], true],
        ['External links', fn($m,$s) => (int)$m['external_links'], false],
        ['Images (alt)', fn($m,$s) => $m['images_total'].' ('.$m['images_alt'].')', false],
        ['Scripts / stylesheets', fn($m,$s) => $m['scripts'].' / '.$m['stylesheets'], false],
        ['Schema types', fn($m,$s) => $m['schema_types'] ? implode(', ',$m['schema_types']) : '—', false],
        ['Tech hints', fn($m,$s) => $m['tech_hints'] ? implode(', ',array_map(fn($t)=>is_array($t)?($t['name']??''):$t,$m['tech_hints'])) : '—', false],
        ['Canonical', fn($m,$s) => $m['canonical'] ?: '—', false],
    ];
    $bodyRows = '';
    foreach ($defs as [$label,$fn,$higherBetter]) {
        $vals = [];
        foreach ($sites as $s) {
            $snap = $snaps[$s['id']];
            $vals[$s['id']] = ($snap && (int)$snap['ok'] === 1) ? $fn(snapshot_metrics($snap),$snap) : null;
        }
        $best = null;
        if ($higherBetter) {
            $nums = array_filter($vals, fn($v) => is_numeric($v));
            if ($nums) $best = max($nums);
        }
        $bodyRows .= '<tr><th>' . e($label) . '</th>';
        foreach ($sites as $s) {
            $snap = $snaps[$s['id']];
            if (!$snap) $bodyRows .= '<td><em>no snapshot yet</em></td>';
            elseif ((int)$snap['ok'] !== 1) $bodyRows .= '<td class="danger-t">Fetch failed: ' . e($snap['error']) . '</td>';
            else {
                $v = $vals[$s['id']];
                $cls = ($best !== null && is_numeric($v) && (float)$v === (float)$best && count(array_filter($vals,fn($x)=>is_numeric($x))) > 1) ? ' class="best"' : '';
                $bodyRows .= '<td' . $cls . '>' . e(is_numeric($v) ? number_format((float)$v) : $v) . '</td>';
            }
        }
        $bodyRows .= '</tr>';
    }
    return '<div class="tablewrap"><table class="compare"><thead>' . $head . '</thead><tbody>'
        . $bodyRows . '</tbody></table></div>'
        . '<small>Highlighted = highest value in that row (same definitions for all sites). '
        . '“sample” snapshots are seeded demo data, not live fetches.</small>';
}
function page_project(PDO $pdo, array $user, int $id): void {
    $p = owned_project_or_404($pdo,$user,$id);
    $sites = project_sites($pdo,$id);
    $runs = fetch_all($pdo,'SELECT * FROM analysis_runs WHERE project_id=? ORDER BY started_at DESC, id DESC LIMIT 10',[$id]);
    $gap = gap_for_project($pdo,$id);
    $keywords = project_keywords($pdo,$id);
    $snapshots = fetch_all($pdo,'SELECT sn.*, s.label AS site_label FROM page_snapshots sn
        JOIN target_sites s ON s.id=sn.site_id WHERE sn.project_id=? ORDER BY sn.created_at DESC, sn.id DESC LIMIT 30',[$id]);

    $siteRows = '';
    foreach ($sites as $s) {
        $snap = latest_snapshot($pdo,(int)$s['id']);
        $siteRows .= '<tr><td><strong>' . e($s['label']) . '</strong>' . ((int)$s['is_own'] ? ' <span class="tag own">you</span>' : '')
            . '<br><small>' . e($s['url']) . '</small></td>'
            . '<td>' . ($snap ? ((int)$snap['ok'] ? score_badge((int)$snap['score']) . ' <small>(' . e($snap['source']) . ')</small>'
                : '<span class="danger-t">failed</span>') : '<em>never analyzed</em>') . '</td>'
            . '<td><form method="post" action="index.php?r=site_delete" class="inline" data-confirm="Remove this site and its snapshots/keywords?">'
            . csrf_field() . '<input type="hidden" name="project_id" value="' . $id . '">'
            . '<input type="hidden" name="site_id" value="' . (int)$s['id'] . '">'
            . '<button class="btn small danger">Remove</button></form></td></tr>';
    }
    $siteOpts = '';
    foreach ($sites as $s) $siteOpts .= '<option value="' . (int)$s['id'] . '">' . e($s['label']) . '</option>';

    // Changes since previous snapshot, per site.
    $changesHtml = '';
    foreach ($sites as $s) {
        $latest = latest_snapshot($pdo,(int)$s['id']);
        if (!$latest || (int)$latest['ok'] !== 1) continue;
        $prev = previous_snapshot($pdo,$latest);
        if (!$prev || (int)$prev['ok'] !== 1) continue;
        $d = diff_snapshots($prev,$latest);
        $items = [];
        foreach ($d['changes'] as $c) $items[] = e($c['field']) . ': ' . e($c['old']) . ' → ' . e($c['new'])
            . ($c['delta'] !== null ? ' (' . ($c['delta'] > 0 ? '+' : '') . (int)$c['delta'] . ')' : '');
        foreach ($d['headings_added'] as $h) $items[] = 'Heading added: ' . e($h);
        foreach ($d['headings_removed'] as $h) $items[] = 'Heading removed: ' . e($h);
        foreach ($d['schema_added'] as $h) $items[] = 'Schema added: ' . e($h);
        foreach ($d['tech_added'] as $h) $items[] = 'Tech hint added: ' . e($h);
        $changesHtml .= '<div class="card"><h4>' . e($s['label']) . ' — score '
            . ($d['score_delta'] > 0 ? '+' : '') . (int)$d['score_delta'] . ' since previous snapshot</h4>'
            . ($items ? '<ul><li>' . implode('</li><li>',$items) . '</li></ul>' : '<p>No tracked changes.</p>') . '</div>';
    }

    $gapRows = '';
    foreach (array_slice($gap['gap'],0,100) as $g) {
        $gapRows .= '<tr><td>' . e($g['keyword']) . '</td><td>' . e(implode(', ',$g['competitors']))
            . '</td><td>' . (int)$g['competitor_count'] . '</td></tr>';
    }
    $kwRows = '';
    foreach (array_slice($keywords,0,200) as $k) {
        $kwRows .= '<tr><td>' . e($k['site_label']) . ((int)$k['is_own'] ? ' (you)' : '') . '</td><td>' . e($k['keyword'])
            . '</td><td>' . e($k['volume_note'] ?: '—') . '</td><td>' . e($k['position_note'] ?: '—')
            . '</td><td>' . e($k['source']) . '</td>'
            . '<td><form method="post" action="index.php?r=keyword_delete" class="inline">' . csrf_field()
            . '<input type="hidden" name="project_id" value="' . $id . '"><input type="hidden" name="keyword_id" value="' . (int)$k['id'] . '">'
            . '<button class="btn small ghost">Delete</button></form></td></tr>';
    }
    $snapRows = '';
    foreach ($snapshots as $sn) {
        $snapRows .= '<tr><td><a href="index.php?r=snapshot&id=' . (int)$sn['id'] . '">#' . (int)$sn['id'] . '</a></td>'
            . '<td>' . e($sn['site_label']) . '</td><td>' . e($sn['source']) . '</td>'
            . '<td>' . ((int)$sn['ok'] ? score_badge((int)$sn['score']) : '<span class="danger-t">' . e($sn['error']) . '</span>') . '</td>'
            . '<td>' . e(display_dt($sn['created_at'],tz($pdo))) . '</td></tr>';
    }
    $runRows = '';
    foreach ($runs as $r) $runRows .= '<tr><td>#' . (int)$r['id'] . '</td><td><span class="tag">' . e($r['status'])
        . '</span></td><td>' . e($r['detail']) . '</td><td>' . e(display_dt($r['started_at'],tz($pdo))) . '</td></tr>';

    $body = '<h1>' . e($p['name']) . '</h1><p>' . e($p['description'] ?: '') . '</p>'
        . '<p><span class="tag">' . e($p['status']) . '</span> · auto re-analyze: '
        . ((int)$p['auto_reanalyze_days'] > 0 ? 'every ' . (int)$p['auto_reanalyze_days'] . ' day(s) via cron' : 'off') . '</p>'
        . '<form method="post" action="index.php?r=analyze" class="inline">' . csrf_field()
        . '<input type="hidden" name="project_id" value="' . $id . '">'
        . '<button class="btn">Run live analysis (fetch all sites)</button></form> '
        . '<a class="btn ghost" href="index.php?r=export&id=' . $id . '&type=comparison">Export comparison CSV</a> '
        . '<a class="btn ghost" href="index.php?r=export&id=' . $id . '&type=gap">Export gap CSV</a>'
        . '<h2>Sites</h2><div class="tablewrap"><table><thead><tr><th>Site</th><th>Latest score</th><th></th></tr></thead><tbody>'
        . ($siteRows ?: '<tr><td colspan="3">No sites yet.</td></tr>') . '</tbody></table></div>'
        . '<form method="post" action="index.php?r=site_add" class="card">' . csrf_field()
        . '<input type="hidden" name="project_id" value="' . $id . '"><h3>Add site</h3>'
        . '<label>Label <input name="label" placeholder="Competitor C"></label>'
        . '<label>URL <input name="url" required placeholder="https://competitor.com"></label>'
        . '<label class="check"><input type="checkbox" name="is_own" value="1"> This is our site (replaces current “you”)</label>'
        . '<button class="btn small">Add site</button></form>'
        . '<h2>Side-by-side comparison (latest snapshot per site)</h2>'
        . ($sites ? comparison_table($pdo,$sites) : '<p>Add sites first.</p>')
        . '<h2>Changes since previous snapshot</h2>' . ($changesHtml ?: '<p>Run analysis at least twice per site to see change detection.</p>')
        . '<h2>Content-gap keywords</h2>'
        . '<p>Your keywords: <strong>' . (int)$gap['own_count'] . '</strong> · competitor keywords: <strong>'
        . (int)$gap['competitor_keyword_count'] . '</strong> · gap: <strong>' . count($gap['gap']) . '</strong>'
        . ' · shared: ' . count($gap['shared']) . ' · only you: ' . count($gap['own_unique']) . '</p>'
        . '<small>Keyword sets are entered/imported by you (or labelled sample). No keyword API is connected, '
        . 'so volumes/positions are only what you supply.</small>'
        . '<div class="tablewrap"><table><thead><tr><th>Gap keyword (competitors have, you don\'t)</th><th>Covered by</th><th># competitors</th></tr></thead><tbody>'
        . ($gapRows ?: '<tr><td colspan="3">No gap keywords. Import competitor keyword lists below.</td></tr>') . '</tbody></table></div>'
        . '<form method="post" action="index.php?r=keyword_import" enctype="multipart/form-data" class="card">' . csrf_field()
        . '<input type="hidden" name="project_id" value="' . $id . '"><h3>Add / import keywords</h3>'
        . '<label>For site <select name="site_id">' . $siteOpts . '</select></label>'
        . '<label>Keywords (one per line, or CSV: keyword,volume,position) '
        . '<textarea name="keywords" rows="5" placeholder="keyword,volume,position&#10;best widgets,1200,3"></textarea></label>'
        . '<label>…or upload CSV/TXT (max 256 KB) <input type="file" name="keyword_file" accept=".csv,.txt"></label>'
        . '<button class="btn small">Import keywords</button></form>'
        . '<div class="tablewrap"><table><thead><tr><th>Site</th><th>Keyword</th><th>Volume (yours)</th><th>Position (yours)</th><th>Source</th><th></th></tr></thead><tbody>'
        . ($kwRows ?: '<tr><td colspan="6">No keywords yet.</td></tr>') . '</tbody></table></div>'
        . '<h2>Snapshot history</h2><div class="tablewrap"><table><thead><tr><th>ID</th><th>Site</th><th>Source</th><th>Score / error</th><th>When</th></tr></thead><tbody>'
        . ($snapRows ?: '<tr><td colspan="5">No snapshots yet — run analysis.</td></tr>') . '</tbody></table></div>'
        . '<h2>Analysis runs</h2><div class="tablewrap"><table><thead><tr><th>Run</th><th>Status</th><th>Detail</th><th>Started</th></tr></thead><tbody>'
        . ($runRows ?: '<tr><td colspan="4">No runs yet.</td></tr>') . '</tbody></table></div>'
        . '<h2>Project settings</h2><form method="post" action="index.php?r=project_update" class="card">' . csrf_field()
        . '<input type="hidden" name="project_id" value="' . $id . '">'
        . '<label>Name <input name="name" required value="' . e($p['name']) . '"></label>'
        . '<label>Description <textarea name="description" rows="2">' . e($p['description']) . '</textarea></label>'
        . '<label>Status <select name="status"><option value="active"' . ($p['status']==='active'?' selected':'') . '>active</option>'
        . '<option value="archived"' . ($p['status']==='archived'?' selected':'') . '>archived</option></select></label>'
        . '<label>Auto re-analyze every N days via cron (0 = off) '
        . '<input type="number" name="auto_reanalyze_days" min="0" max="90" value="' . (int)$p['auto_reanalyze_days'] . '"></label>'
        . '<button class="btn small">Save settings</button></form>'
        . '<form method="post" action="index.php?r=project_delete" data-confirm="Delete this project, its sites, snapshots and keywords?">'
        . csrf_field() . '<input type="hidden" name="project_id" value="' . $id . '">'
        . '<button class="btn danger">Delete project</button></form>'
        . not_connected_box();
    layout($pdo,$user,$p['name'],$body);
}
function post_analyze(PDO $pdo, array $user, string $ip): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    $p = owned_project_or_404($pdo,$user,$id);
    if (!rate_limit_ok($pdo,'analyze',$ip,30)) { flash('Too many analysis runs. Please wait.','err'); redirect('project',['id'=>$id]); }
    try {
        $run = run_analysis($pdo,$p,(int)$user['id']);
        flash('Analysis ' . $run['status'] . ': ' . $run['detail'],
            $run['status'] === 'failed' ? 'err' : 'ok');
    } catch (AnalyzerException $ex) { flash($ex->getMessage(),'err'); }
    redirect('project',['id'=>$id]);
}
function post_site_add(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    $p = owned_project_or_404($pdo,$user,$id);
    try {
        add_site($pdo,$p,trim($_POST['label'] ?? ''),trim($_POST['url'] ?? ''),!empty($_POST['is_own']));
        $pdo->prepare('UPDATE projects SET updated_at=? WHERE id=?')->execute([fmt_utc(now_utc()),$id]);
        flash('Site added.');
    } catch (AnalyzerException $ex) { flash($ex->getMessage(),'err'); }
    redirect('project',['id'=>$id]);
}
function delete_site_cascade(PDO $pdo, int $siteId): void {
    $pdo->prepare('DELETE FROM page_snapshots WHERE site_id=?')->execute([$siteId]);
    $pdo->prepare('DELETE FROM site_keywords WHERE site_id=?')->execute([$siteId]);
    $pdo->prepare('DELETE FROM target_sites WHERE id=?')->execute([$siteId]);
}
function post_site_delete(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    owned_project_or_404($pdo,$user,$id);
    $site = fetch_one($pdo,'SELECT * FROM target_sites WHERE id=? AND project_id=?',[(int)($_POST['site_id'] ?? 0),$id]);
    if ($site) { delete_site_cascade($pdo,(int)$site['id']); flash('Site removed.'); }
    redirect('project',['id'=>$id]);
}
function post_project_update(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    owned_project_or_404($pdo,$user,$id);
    $name = substr(trim($_POST['name'] ?? ''),0,160);
    $status = in_array($_POST['status'] ?? '',['active','archived'],true) ? $_POST['status'] : 'active';
    $days = max(0,min(90,(int)($_POST['auto_reanalyze_days'] ?? 0)));
    if ($name === '') { flash('Name is required.','err'); redirect('project',['id'=>$id]); }
    $pdo->prepare('UPDATE projects SET name=?,description=?,status=?,auto_reanalyze_days=?,updated_at=? WHERE id=?')
        ->execute([$name,substr(trim($_POST['description'] ?? ''),0,1000),$status,$days,fmt_utc(now_utc()),$id]);
    flash('Project settings saved.');
    redirect('project',['id'=>$id]);
}
function post_project_delete(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    owned_project_or_404($pdo,$user,$id);
    foreach (project_sites($pdo,$id) as $s) delete_site_cascade($pdo,(int)$s['id']);
    $pdo->prepare('DELETE FROM analysis_runs WHERE project_id=?')->execute([$id]);
    $pdo->prepare('DELETE FROM projects WHERE id=?')->execute([$id]);
    audit($pdo,$user['email'],'project_delete',(string)$id);
    flash('Project deleted.');
    redirect('projects');
}
function post_keyword_import(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    owned_project_or_404($pdo,$user,$id);
    $site = fetch_one($pdo,'SELECT * FROM target_sites WHERE id=? AND project_id=?',[(int)($_POST['site_id'] ?? 0),$id]);
    if (!$site) { flash('Choose a site in this project.','err'); redirect('project',['id'=>$id]); }
    $text = trim($_POST['keywords'] ?? '');
    if (!empty($_FILES['keyword_file']) && ($_FILES['keyword_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $f = $_FILES['keyword_file'];
        if ($f['error'] !== UPLOAD_ERR_OK || $f['size'] > 262144 || !is_uploaded_file($f['tmp_name'])) {
            flash('Upload failed or file over 256 KB.','err'); redirect('project',['id'=>$id]);
        }
        $ext = strtolower(pathinfo($f['name'] ?? '',PATHINFO_EXTENSION));
        if (!in_array($ext,['csv','txt'],true)) { flash('Only .csv or .txt keyword files are accepted.','err'); redirect('project',['id'=>$id]); }
        $text .= "\n" . (string)file_get_contents($f['tmp_name']);
    }
    $rows = parse_keyword_csv($text);
    if (!$rows) { flash('No keywords found in the input.','err'); redirect('project',['id'=>$id]); }
    $added = import_keywords($pdo,$site,$rows,'csv');
    flash("Imported $added new keyword(s) for {$site['label']} (" . count($rows) . ' parsed, duplicates skipped).');
    redirect('project',['id'=>$id]);
}
function post_keyword_delete(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['project_id'] ?? 0);
    owned_project_or_404($pdo,$user,$id);
    $pdo->prepare('DELETE FROM site_keywords WHERE id=? AND project_id=?')
        ->execute([(int)($_POST['keyword_id'] ?? 0),$id]);
    flash('Keyword deleted.');
    redirect('project',['id'=>$id]);
}
function page_snapshot(PDO $pdo, array $user, int $id): void {
    $snap = fetch_one($pdo,'SELECT sn.*, s.label AS site_label, s.url AS site_url FROM page_snapshots sn
        JOIN target_sites s ON s.id=sn.site_id WHERE sn.id=?',[$id]);
    if (!$snap) { http_response_code(404); layout($pdo,$user,'Not found','<h1>Snapshot not found</h1>'); return; }
    owned_project_or_404($pdo,$user,(int)$snap['project_id']);
    $body = '<p><a href="index.php?r=project&id=' . (int)$snap['project_id'] . '">← Back to project</a></p>'
        . '<h1>Snapshot #' . (int)$snap['id'] . ' — ' . e($snap['site_label']) . '</h1>'
        . '<p>Source: <strong>' . e($snap['source']) . '</strong>'
        . ($snap['source'] === 'sample' ? ' (seeded sample data, not a live fetch)' : ' (live public-page fetch)')
        . ' · ' . e(display_dt($snap['created_at'],tz($pdo))) . ' · URL: ' . e($snap['url_final'] ?: $snap['site_url']) . '</p>';
    if ((int)$snap['ok'] !== 1) {
        $body .= '<div class="flash err">Fetch failed: ' . e($snap['error']) . '</div>'
            . '<p>No metrics were invented for this snapshot. Fix the URL/site availability and run analysis again.</p>';
        layout($pdo,$user,'Snapshot',$body); return;
    }
    $m = snapshot_metrics($snap);
    $scored = ['score'=>(int)$snap['score'],'breakdown'=>json_decode($snap['score_json'] ?? '[]',true) ?: []];
    $findings = json_decode($snap['findings_json'] ?? '[]',true) ?: [];
    $headings = json_decode($snap['headings_json'] ?? '[]',true) ?: [];
    $tech = json_decode($snap['tech_hints_json'] ?? '[]',true) ?: [];
    $headers = json_decode($snap['headers_json'] ?? '{}',true) ?: [];
    $body .= '<p>HTTP ' . (int)$snap['http_status'] . ' · ' . (int)$snap['fetch_ms'] . ' ms · '
        . number_format((int)$snap['bytes']) . ' bytes · Score ' . score_badge((int)$snap['score']) . '</p>'
        . metrics_table($m) . scorecard_html($scored) . findings_html($findings);
    $body .= '<h3>Headings found</h3><ul>';
    foreach ($headings as $h) $body .= '<li>H' . (int)$h['level'] . ': ' . e($h['text']) . '</li>';
    $body .= ($headings ? '' : '<li>None</li>') . '</ul><h3>Tech hints (heuristics + evidence)</h3><ul>';
    foreach ($tech as $t) $body .= '<li><strong>' . e(is_array($t) ? ($t['name'] ?? '') : $t) . '</strong>'
        . (is_array($t) && !empty($t['evidence']) ? ' — ' . e($t['evidence']) : '') . '</li>';
    $body .= ($tech ? '' : '<li>None detected</li>') . '</ul>';
    if ($headers) {
        $body .= '<h3>Response headers (kept subset)</h3><div class="tablewrap"><table><tbody>';
        foreach ($headers as $k=>$v) $body .= '<tr><th>' . e($k) . '</th><td>' . e($v) . '</td></tr>';
        $body .= '</tbody></table></div>';
    }
    $prev = previous_snapshot($pdo,$snap);
    if ($prev && (int)$prev['ok'] === 1) {
        $d = diff_snapshots($prev,$snap);
        $body .= '<h3>Changes vs previous snapshot #' . (int)$prev['id'] . '</h3>';
        if ($d['changes'] || $d['headings_added'] || $d['headings_removed'] || $d['schema_added'] || $d['tech_added']) {
            $body .= '<ul>';
            foreach ($d['changes'] as $c) $body .= '<li>' . e($c['field']) . ': ' . e($c['old']) . ' → ' . e($c['new']) . '</li>';
            foreach ($d['headings_added'] as $h) $body .= '<li>Heading added: ' . e($h) . '</li>';
            foreach ($d['headings_removed'] as $h) $body .= '<li>Heading removed: ' . e($h) . '</li>';
            foreach ($d['schema_added'] as $h) $body .= '<li>Schema added: ' . e($h) . '</li>';
            foreach ($d['schema_removed'] as $h) $body .= '<li>Schema removed: ' . e($h) . '</li>';
            foreach ($d['tech_added'] as $h) $body .= '<li>Tech hint added: ' . e($h) . '</li>';
            foreach ($d['tech_removed'] as $h) $body .= '<li>Tech hint removed: ' . e($h) . '</li>';
            $body .= '</ul>';
        } else $body .= '<p>No tracked changes.</p>';
    }
    layout($pdo,$user,'Snapshot',$body);
}
function export_csv(PDO $pdo, array $user, int $id, string $type): void {
    $p = owned_project_or_404($pdo,$user,$id);
    $sites = project_sites($pdo,$id);
    if ($type === 'gap') {
        $gap = gap_for_project($pdo,$id);
        $rows = [['keyword','covered_by_competitors','competitor_count','note']];
        foreach ($gap['gap'] as $g) $rows[] = [$g['keyword'],implode('; ',$g['competitors']),$g['competitor_count'],
            'Gap: competitor has it, own site does not. Keyword sets are user-entered/imported.'];
        $filename = 'keyword-gap-project-' . $id . '.csv';
    } else {
        $rows = [['site_label','is_own','url','snapshot_source','snapshot_at_utc','http_status','score','title',
            'meta_description','word_count','h1','h2','h3','internal_links','external_links','images','images_alt',
            'scripts','stylesheets','schema_types','tech_hints','canonical','fetch_ms','bytes','error']];
        foreach ($sites as $s) {
            $snap = latest_snapshot($pdo,(int)$s['id']);
            if (!$snap) { $rows[] = [$s['label'],(int)$s['is_own'],$s['url'],'none','','','','','','','','','','','','','','','','','','','','','no snapshot yet']; continue; }
            $m = snapshot_metrics($snap);
            $rows[] = [$s['label'],(int)$s['is_own'],$s['url'],$snap['source'],$snap['created_at'],$snap['http_status'],
                $snap['score'],$m['title'],$m['meta_description'],$m['word_count'],$m['h1_count'],$m['h2_count'],$m['h3_count'],
                $m['internal_links'],$m['external_links'],$m['images_total'],$m['images_alt'],$m['scripts'],$m['stylesheets'],
                implode('; ',$m['schema_types']),
                implode('; ',array_map(fn($t)=>is_array($t)?($t['name']??''):$t,$m['tech_hints'])),
                $m['canonical'],$snap['fetch_ms'],$snap['bytes'],$snap['error']];
        }
        $filename = 'comparison-project-' . $id . '.csv';
    }
    audit($pdo,$user['email'],'export_csv',"$type project $id");
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    echo to_csv($rows);
    exit;
}

/* ---------------- Profile / admin ---------------- */
function page_profile(PDO $pdo, array $user, string $method): void {
    if ($method === 'POST') {
        check_csrf();
        if (!empty($_POST['new_password'])) {
            if (!password_verify($_POST['current_password'] ?? '', fetch_one($pdo,'SELECT password_hash FROM users WHERE id=?',[$user['id']])['password_hash'])
                || strlen($_POST['new_password']) < 10) {
                flash('Current password wrong, or new password under 10 characters.','err'); redirect('profile');
            }
            $pdo->prepare('UPDATE users SET password_hash=? WHERE id=?')
                ->execute([password_hash($_POST['new_password'],PASSWORD_DEFAULT),$user['id']]);
            flash('Password changed.');
        } else {
            $name = substr(trim($_POST['name'] ?? ''),0,120);
            if ($name !== '') $pdo->prepare('UPDATE users SET name=? WHERE id=?')->execute([$name,$user['id']]);
            flash('Profile saved.');
        }
        redirect('profile');
    }
    $body = '<h1>Profile</h1><form method="post" class="card narrow">' . csrf_field()
        . '<label>Name <input name="name" value="' . e($user['name']) . '"></label>'
        . '<label>Email <input value="' . e($user['email']) . '" disabled></label>'
        . '<button class="btn small">Save profile</button></form>'
        . '<form method="post" class="card narrow">' . csrf_field()
        . '<h3>Change password</h3>'
        . '<label>Current password <input type="password" name="current_password"></label>'
        . '<label>New password (10+) <input type="password" name="new_password" minlength="10"></label>'
        . '<button class="btn small">Change password</button></form>';
    layout($pdo,$user,'Profile',$body);
}
function page_admin(PDO $pdo, array $user): void {
    $users = fetch_all($pdo,'SELECT id,name,email,role,is_active,created_at FROM users ORDER BY id');
    $auditRows = fetch_all($pdo,'SELECT * FROM audit_logs ORDER BY id DESC LIMIT 30');
    $stats = [
        'Users' => fetch_one($pdo,'SELECT COUNT(*) AS c FROM users')['c'],
        'Projects' => fetch_one($pdo,'SELECT COUNT(*) AS c FROM projects')['c'],
        'Sites' => fetch_one($pdo,'SELECT COUNT(*) AS c FROM target_sites')['c'],
        'Snapshots' => fetch_one($pdo,'SELECT COUNT(*) AS c FROM page_snapshots')['c'],
        'Failed snapshots' => fetch_one($pdo,'SELECT COUNT(*) AS c FROM page_snapshots WHERE ok=0')['c'],
    ];
    $statHtml = '';
    foreach ($stats as $k=>$v) $statHtml .= '<div class="card"><strong>' . (int)$v . '</strong>' . e($k) . '</div>';
    $userRows = '';
    foreach ($users as $u) {
        $userRows .= '<tr><td>' . e($u['name']) . '</td><td>' . e($u['email']) . '</td><td>' . e($u['role'])
            . '</td><td>' . ((int)$u['is_active'] ? 'active' : 'disabled') . '</td>'
            . '<td><form method="post" action="index.php?r=admin_user" class="inline-form">' . csrf_field()
            . '<input type="hidden" name="user_id" value="' . (int)$u['id'] . '">'
            . '<select name="role"><option value="user"' . ($u['role']==='user'?' selected':'') . '>user</option>'
            . '<option value="admin"' . ($u['role']==='admin'?' selected':'') . '>admin</option></select>'
            . '<select name="is_active"><option value="1"' . ((int)$u['is_active']?' selected':'') . '>active</option>'
            . '<option value="0"' . (!(int)$u['is_active']?' selected':'') . '>disabled</option></select>'
            . '<input name="reset_password" type="password" placeholder="Reset password (optional, 10+)">'
            . '<button class="btn small">Save</button></form></td></tr>';
    }
    $auditHtml = '';
    foreach ($auditRows as $a) $auditHtml .= '<tr><td>' . e($a['actor']) . '</td><td>' . e($a['action'])
        . '</td><td>' . e($a['detail']) . '</td><td>' . e(display_dt($a['created_at'],tz($pdo))) . '</td></tr>';
    $body = '<h1>Admin</h1><div class="grid stats">' . $statHtml . '</div>'
        . '<h2>Settings</h2><form method="post" action="index.php?r=admin_settings" class="card">' . csrf_field()
        . '<label>App name <input name="app_name" value="' . e(app_name($pdo)) . '"></label>'
        . '<label>Timezone <input name="timezone" value="' . e(tz($pdo)) . '"></label>'
        . '<label>Currency code <input name="currency" maxlength="8" value="' . e(setting($pdo,'currency','INR')) . '"></label>'
        . '<label>Contact email <input name="contact_email" value="' . e(setting($pdo,'contact_email')) . '"></label>'
        . '<button class="btn small">Save settings</button></form>'
        . not_connected_box()
        . '<h2>Users</h2><div class="tablewrap"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Manage</th></tr></thead><tbody>'
        . $userRows . '</tbody></table></div>'
        . '<h2>Audit log (latest 30)</h2><div class="tablewrap"><table><thead><tr><th>Actor</th><th>Action</th><th>Detail</th><th>When</th></tr></thead><tbody>'
        . ($auditHtml ?: '<tr><td colspan="4">No audit entries.</td></tr>') . '</tbody></table></div>';
    layout($pdo,$user,'Admin',$body);
}
function post_admin_user(PDO $pdo, array $user): void {
    check_csrf();
    $id = (int)($_POST['user_id'] ?? 0);
    $role = in_array($_POST['role'] ?? '',['user','admin'],true) ? $_POST['role'] : 'user';
    $active = ($_POST['is_active'] ?? '1') === '1' ? 1 : 0;
    if ($id === (int)$user['id'] && ($role !== 'admin' || $active !== 1)) {
        flash('You cannot demote or disable your own admin account.','err'); redirect('admin');
    }
    $pdo->prepare('UPDATE users SET role=?,is_active=? WHERE id=?')->execute([$role,$active,$id]);
    if (!empty($_POST['reset_password'])) {
        if (strlen($_POST['reset_password']) < 10) { flash('Reset password must be 10+ characters.','err'); redirect('admin'); }
        $pdo->prepare('UPDATE users SET password_hash=? WHERE id=?')
            ->execute([password_hash($_POST['reset_password'],PASSWORD_DEFAULT),$id]);
    }
    audit($pdo,$user['email'],'admin_user_update',"user $id role=$role active=$active");
    flash('User updated.');
    redirect('admin');
}
function post_admin_settings(PDO $pdo, array $user): void {
    check_csrf();
    $tzIn = trim($_POST['timezone'] ?? 'Asia/Kolkata');
    if (!valid_tz($tzIn)) { flash('Invalid timezone.','err'); redirect('admin'); }
    set_setting($pdo,'app_name',substr(trim($_POST['app_name'] ?? 'Competitor Website Analyzer'),0,80));
    set_setting($pdo,'timezone',$tzIn);
    set_setting($pdo,'currency',strtoupper(substr(trim($_POST['currency'] ?? 'INR'),0,8)));
    set_setting($pdo,'contact_email',substr(trim($_POST['contact_email'] ?? ''),0,190));
    flash('Settings saved.');
    redirect('admin');
}

/* ---------------- Router ---------------- */
switch ($route) {
    case 'home': page_home($pdo,$user); break;
    case 'quick': if ($method === 'POST') post_quick($pdo,$user,$ip); else redirect('home'); break;
    case 'pricing': case 'faq': case 'privacy': case 'terms': case 'contact': case 'integrations':
        page_static($pdo,$user,$route); break;
    case 'login': case 'register':
        if ($method === 'POST') post_auth($pdo,$route,$ip); else page_auth($pdo,$user,$route); break;
    case 'logout':
        if ($method === 'POST') { check_csrf(); $_SESSION = []; session_destroy(); }
        redirect('home'); break;
    case 'dashboard': page_dashboard($pdo,require_login($user)); break;
    case 'projects': page_projects($pdo,require_login($user)); break;
    case 'project_new': page_project_new($pdo,require_login($user)); break;
    case 'project_create': if ($method === 'POST') post_project_create($pdo,require_login($user)); else redirect('project_new'); break;
    case 'project': page_project($pdo,require_login($user),(int)($_GET['id'] ?? 0)); break;
    case 'analyze': if ($method === 'POST') post_analyze($pdo,require_login($user),$ip); else redirect('projects'); break;
    case 'site_add': if ($method === 'POST') post_site_add($pdo,require_login($user)); else redirect('projects'); break;
    case 'site_delete': if ($method === 'POST') post_site_delete($pdo,require_login($user)); else redirect('projects'); break;
    case 'project_update': if ($method === 'POST') post_project_update($pdo,require_login($user)); else redirect('projects'); break;
    case 'project_delete': if ($method === 'POST') post_project_delete($pdo,require_login($user)); else redirect('projects'); break;
    case 'keyword_import': if ($method === 'POST') post_keyword_import($pdo,require_login($user)); else redirect('projects'); break;
    case 'keyword_delete': if ($method === 'POST') post_keyword_delete($pdo,require_login($user)); else redirect('projects'); break;
    case 'snapshot': page_snapshot($pdo,require_login($user),(int)($_GET['id'] ?? 0)); break;
    case 'export': export_csv($pdo,require_login($user),(int)($_GET['id'] ?? 0),$_GET['type'] ?? 'comparison'); break;
    case 'profile': page_profile($pdo,require_login($user),$method); break;
    case 'admin': page_admin($pdo,require_admin($user)); break;
    case 'admin_user': if ($method === 'POST') post_admin_user($pdo,require_admin($user)); else redirect('admin'); break;
    case 'admin_settings': if ($method === 'POST') post_admin_settings($pdo,require_admin($user)); else redirect('admin'); break;
    default:
        http_response_code(404);
        layout($pdo,$user,'Not found','<h1>404 — page not found</h1><p><a href="index.php">Go home</a></p>');
}
