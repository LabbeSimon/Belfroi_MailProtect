<?php
/**
 * Belfroi Mail Protect — bibliothèque commune du site.
 *
 * Le site ne touche jamais aux boîtes : il lit/écrit la base partagée et dépose des « jobs »
 * que le service root `belfroi-mailprotect` exécute (doveadm move, envoi des défis…).
 *
 * Configuration : le même fichier que les autres composants,
 * /etc/belfroi-mail-protect/config.json (ou variable d'environnement BMP_CONFIG).
 * Il doit être lisible par l'utilisateur web et autorisé par open_basedir.
 */
declare(strict_types=1);

/**
 * La connexion au tableau de bord passe toujours par Rayor Connect : ce n'est pas une option.
 * client_id = public_host de l'instance, sans secret partagé.
 */
const CONNECT_URL = 'https://connect.rayor.fr';
const POW_BITS    = 15;      // preuve de travail du défi (~32 000 empreintes, 1 à 2 s dans un navigateur)

/** Configuration partagée (config.json), lue une fois par requête. */
function bmp_config(): array
{
    static $cfg = null;
    if ($cfg === null) {
        $path = getenv('BMP_CONFIG') ?: '/etc/belfroi-mail-protect/config.json';
        $raw = @file_get_contents($path);
        $cfg = $raw !== false ? json_decode($raw, true) : null;
        if (!is_array($cfg) || empty($cfg['public_host'])) {
            http_response_code(500);
            header('Content-Type: text/plain; charset=utf-8');
            echo "Belfroi Mail Protect : configuration illisible ($path).";
            exit;
        }
    }
    return $cfg;
}

function bmp_cfg(string $k, mixed $def = null): mixed
{
    $v = bmp_config()[$k] ?? null;
    return ($v === null || $v === '') ? $def : $v;
}

/** Domaine public de l'instance (client_id Rayor Connect). */
function bmp_host(): string
{
    return trim((string) bmp_cfg('public_host'), " /");
}

/** Comptes Rayor Connect autorisés -> boîtes qu'ils pilotent (clé « owners » de la configuration). */
function bmp_owners(): array
{
    $out = [];
    foreach ((array) bmp_cfg('owners', []) as $email => $boxes) {
        $out[strtolower(trim((string) $email))] = array_values(array_map(fn($b) => strtolower(trim((string) $b)), (array) $boxes));
    }
    return $out;
}

/** Durée de validité d'un lien de défi, en jours. */
function bmp_challenge_days(): int
{
    return (int) bmp_cfg('challenge_valid_days', 14);
}

/** Lien « Découvrir Belfroi Mail Protect » des pages de défi ('' = pas de bloc promotionnel). */
function bmp_promo_url(): string
{
    $u = (string) bmp_cfg('promo_url', '');
    if ($u === '' && bmp_cfg('landing_page', false)) {
        $u = '/?ref=defi';
    }
    return $u;
}

function bmp_db(): SQLite3
{
    static $db = null;
    if ($db === null) {
        $db = new SQLite3((string) bmp_cfg('database', '/var/lib/belfroi-mail-protect/bmp.db'));
        $db->busyTimeout(5000);
        $db->exec('PRAGMA journal_mode=WAL');
    }
    return $db;
}

function bmp_q(string $sql, array $p = []): SQLite3Result
{
    $st = bmp_db()->prepare($sql);
    foreach ($p as $k => $v) {
        $st->bindValue(is_int($k) ? $k + 1 : $k, $v, is_int($v) ? SQLITE3_INTEGER : (is_null($v) ? SQLITE3_NULL : SQLITE3_TEXT));
    }
    return $st->execute();
}

function bmp_all(string $sql, array $p = []): array
{
    $r = bmp_q($sql, $p);
    $out = [];
    while ($row = $r->fetchArray(SQLITE3_ASSOC)) {
        $out[] = $row;
    }
    return $out;
}

function bmp_one(string $sql, array $p = []): ?array
{
    $row = bmp_q($sql, $p)->fetchArray(SQLITE3_ASSOC);
    return $row ?: null;
}

function bmp_setting(string $k, string $def = ''): string
{
    $r = bmp_one('SELECT v FROM settings WHERE k = ?', [$k]);
    return $r ? (string) $r['v'] : $def;
}

function bmp_set_setting(string $k, string $v): void
{
    bmp_q('INSERT INTO settings(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [$k, $v]);
}

function e(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function bmp_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }
    session_name('bmp_sid');
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    session_start();
}

function bmp_csrf(): string
{
    bmp_session();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
    }
    return $_SESSION['csrf'];
}

function bmp_check_csrf(): bool
{
    bmp_session();
    return isset($_POST['csrf'], $_SESSION['csrf']) && hash_equals($_SESSION['csrf'], (string) $_POST['csrf']);
}

function bmp_user_boxes(): array
{
    bmp_session();
    $email = $_SESSION['bmp_email'] ?? '';
    return bmp_owners()[$email] ?? [];
}

function bmp_flash(?string $msg = null): ?string
{
    bmp_session();
    if ($msg !== null) {
        $_SESSION['flash'] = $msg;
        return null;
    }
    $m = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);
    return $m;
}

/** Date SQLite (UTC) -> heure locale lisible (« timezone » de la configuration). */
function bmp_when(?string $utc): string
{
    if (!$utc) {
        return '';
    }
    $tz = new DateTimeZone((string) bmp_cfg('timezone', 'Europe/Paris'));
    $d = new DateTime($utc, new DateTimeZone('UTC'));
    $d->setTimezone($tz);
    $today = (new DateTime('now', $tz))->format('Y-m-d');
    return $d->format('Y-m-d') === $today ? $d->format('H:i') : $d->format('d/m H:i');
}

/** Compteurs publics de la boîte de démo (agrégats seulement, aucune donnée personnelle). */
function bmp_public_stats(int $days = 30): array
{
    $box = strtolower((string) bmp_cfg('public_stats_mailbox', ''));
    $since = "-{$days} days";
    $count = fn(string $where) => (int) (bmp_one("SELECT COUNT(*) n FROM messages WHERE mailbox = ? AND ts > datetime('now', ?) AND $where", [$box, $since])['n'] ?? 0);
    return [
        'analysed' => $count('1'),
        'held'     => $count("status IN ('quarantined','released')"),
        'spoof'    => $count("reason = 'spoof'"),
        'verified' => (int) (bmp_one("SELECT COUNT(*) n FROM challenges WHERE mailbox = ? AND status = 'done' AND solved_at > datetime('now', ?)", [$box, $since])['n'] ?? 0),
    ];
}

/* ------------------------------------------------------------------ gabarit */

function bmp_head(string $title, string $desc = '', bool $index = true, string $bodyClass = ''): void
{
    $t = e($title);
    $d = e($desc ?: 'Belfroi Mail Protect protège votre boîte mail du spam, de l’hameçonnage et des usurpations.');
    $robots = $index ? 'index,follow' : 'noindex,nofollow';
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self' " . CONNECT_URL);
    echo <<<HTML
<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$t</title>
<meta name="description" content="$d">
<meta name="robots" content="$robots">
<meta property="og:title" content="$t">
<meta property="og:description" content="$d">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Belfroi Mail Protect">
<meta name="theme-color" content="#07297E">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2 4 7v8c0 7.4 5.1 13.6 12 15 6.9-1.4 12-7.6 12-15V7z' fill='%2307297E'/%3E%3Cpath d='M9 12h14v10H9z' fill='%23fff'/%3E%3Cpath d='m9 12 7 6 7-6' fill='none' stroke='%238e0004' stroke-width='2'/%3E%3C/svg%3E">
<style>
HTML;
    echo bmp_css();
    echo "</style>\n</head>\n<body class=\"" . e($bodyClass) . "\">\n";
}

function bmp_logo(): string
{
    return '<a class="logo" href="/" aria-label="Belfroi Mail Protect, accueil">'
        . '<svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true"><path d="M16 2 4 7v8c0 7.4 5.1 13.6 12 15 6.9-1.4 12-7.6 12-15V7z" fill="var(--blue)"/><path d="M9 12h14v10H9z" fill="#fff"/><path d="m9 12 7 6 7-6" fill="none" stroke="var(--red)" stroke-width="2"/></svg>'
        . '<span><b>BELFROI</b> Mail Protect</span></a>';
}

function bmp_foot(): void
{
    $y = date('Y');
    $org = e((string) bmp_cfg('organization', ''));
    $by = $org !== '' ? "© $y $org · " : '';
    $c = CONNECT_URL;
    echo <<<HTML
<footer class="foot">
  <div class="wrap foot-in">
    <div>{$by}Belfroi Mail Protect · connexion par Rayor Connect</div>
    <nav>
      <a href="$c/mentions-legales">Mentions légales Rayor Connect</a>
      <a href="$c/privacy">Confidentialité</a>
      <a href="/app">Espace client</a>
    </nav>
  </div>
</footer>
</body>
</html>
HTML;
}

function bmp_css(): string
{
    return <<<CSS
:root{--ink:#0d0f14;--sub:#4a4f5c;--faint:#868b97;--line:#e2e4ea;--bg:#fff;--soft:#f4f5f8;--blue:#07297E;--blue2:#0b3bb0;--red:#8e0004;--ok:#0f7a3d;--warn:#9a6200;--card:#fff;--btn:#07297E;--btn2:#0b3bb0}
@media (prefers-color-scheme:dark){:root{--ink:#eef0f5;--sub:#b4b9c5;--faint:#80868f;--line:#2a2e38;--bg:#0c0e13;--soft:#151821;--blue:#6f8ff0;--blue2:#8ea7f5;--red:#ff6b6b;--ok:#4cc38a;--warn:#e0a84a;--card:#11141b;--btn:#2f55c8;--btn2:#3d63d6}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Helvetica Neue",Helvetica,Inter,Arial,sans-serif}
a{color:var(--blue)}
.wrap{max-width:1120px;margin:0 auto;padding:0 24px}
.top{border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);z-index:10}
.top-in{display:flex;align-items:center;justify-content:space-between;height:64px;gap:20px}
.logo{display:flex;align-items:center;gap:10px;color:var(--ink);text-decoration:none;font-size:15px;letter-spacing:.01em}
.logo b{letter-spacing:.08em}
.nav{display:flex;gap:22px;align-items:center;font-size:14px}
.nav a{color:var(--sub);text-decoration:none}.nav a:hover{color:var(--ink)}
.btn{display:inline-flex;align-items:center;gap:8px;background:var(--btn);color:#fff!important;text-decoration:none;border:0;padding:12px 20px;font:600 15px/1 inherit;cursor:pointer;border-radius:0}
.btn:hover{background:var(--btn2)}.btn.ghost{background:transparent;color:var(--ink)!important;border:1px solid var(--line)}
.btn.small{padding:8px 12px;font-size:13px}.btn.red{background:var(--red)}.btn.line{background:transparent;border:1px solid var(--line);color:var(--ink)!important}
.btn[disabled]{opacity:.55;cursor:wait}
.eyebrow{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--red)}
h1,h2,h3{letter-spacing:-.02em;line-height:1.1;margin:0}
.hero{padding:84px 0 64px;border-bottom:1px solid var(--line)}
.hero-grid{display:grid;grid-template-columns:1.25fr .9fr;gap:56px;align-items:center}
.hero h1{font-size:clamp(38px,5.4vw,64px);margin:16px 0 22px}
.hero p.lead{font-size:19px;color:var(--sub);max-width:560px;margin:0 0 30px}
.cta{display:flex;gap:12px;flex-wrap:wrap}
.live{border:1px solid var(--line);background:var(--card)}
.live-h{padding:14px 18px;border-bottom:1px solid var(--line);font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;display:flex;align-items:center;gap:8px}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 0 4px color-mix(in srgb,var(--ok) 20%,transparent)}
.live-row{display:flex;justify-content:space-between;align-items:baseline;padding:16px 18px;border-bottom:1px solid var(--line)}
.live-row:last-child{border-bottom:0}.live-row b{font-size:30px;letter-spacing:-.02em}.live-row span{color:var(--sub);font-size:14px}
.live-note{padding:10px 18px;font-size:12px;color:var(--faint);border-top:1px solid var(--line)}
section.block{padding:80px 0;border-bottom:1px solid var(--line)}
section.block h2{font-size:clamp(28px,3.6vw,42px);margin:12px 0 16px;max-width:760px}
section.block p.intro{color:var(--sub);font-size:18px;max-width:700px;margin:0 0 40px}
.steps{display:grid;grid-template-columns:repeat(3,1fr);border-top:2px solid var(--ink)}
.step{padding:26px 26px 30px 0;border-right:1px solid var(--line);margin-right:26px}.step:last-child{border-right:0}
.step .n{font-size:13px;font-weight:700;color:var(--red);letter-spacing:.1em}
.step h3{font-size:21px;margin:10px 0 10px}.step p{color:var(--sub);margin:0;font-size:15px}
.feats{display:grid;grid-template-columns:repeat(3,1fr);gap:0;border-top:1px solid var(--line);border-left:1px solid var(--line)}
.feat{padding:28px;border-right:1px solid var(--line);border-bottom:1px solid var(--line)}
.feat h3{font-size:18px;margin:14px 0 8px}.feat p{margin:0;color:var(--sub);font-size:15px}
.ico{width:34px;height:34px;display:grid;place-items:center;background:var(--soft);color:var(--blue)}
.split{display:grid;grid-template-columns:1fr 1fr;gap:56px;align-items:center}
.mail{border:1px solid var(--line);background:var(--card);font-size:14px}
.mail-h{padding:12px 16px;border-bottom:1px solid var(--line);color:var(--sub);font-size:13px;line-height:1.7}
.mail-h b{color:var(--ink)}.mail-b{padding:20px 18px}
.mail-b .btn{margin:6px 0 14px}
.promo{margin-top:16px;padding:12px 14px;background:var(--soft);border-left:3px solid var(--red);font-size:13px}
.list{list-style:none;padding:0;margin:0}.list li{padding:12px 0;border-bottom:1px solid var(--line);display:flex;gap:12px}
.list li:before{content:"";flex:0 0 8px;height:8px;margin-top:8px;background:var(--red)}
form.lead{display:grid;grid-template-columns:1fr 1fr;gap:14px;max-width:760px}
form.lead .full{grid-column:1/-1}
label{font-size:13px;font-weight:600;color:var(--sub);display:block;margin-bottom:6px}
input[type=text],input[type=email],input[type=number],textarea,select{width:100%;padding:12px 13px;border:1px solid var(--line);background:var(--card);color:var(--ink);font:15px/1.4 inherit;border-radius:0}
input:focus,textarea:focus{outline:2px solid var(--blue);outline-offset:-1px}
.hp{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
.note{font-size:13px;color:var(--faint)}
.flash{padding:12px 16px;border:1px solid var(--line);border-left:3px solid var(--ok);background:var(--soft);margin:0 0 22px}
.flash.err{border-left-color:var(--red)}
.foot{padding:34px 0;color:var(--faint);font-size:13px}
.foot-in{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}.foot nav{display:flex;gap:18px;flex-wrap:wrap}
.foot a{color:var(--faint);text-decoration:none}.foot a:hover{color:var(--ink)}
/* page défi */
.center{min-height:calc(100vh - 64px - 90px);display:grid;place-items:center;padding:40px 20px}
.panel{max-width:520px;width:100%;border:1px solid var(--line);background:var(--card)}
.panel-b{padding:34px 32px}.panel h1{font-size:28px;margin:12px 0 14px}.panel p{color:var(--sub);margin:0 0 16px}
.meta{background:var(--soft);padding:12px 14px;font-size:14px;margin:0 0 22px;line-height:1.7;word-break:break-word}
.meta b{color:var(--ink)}
.check{display:flex;align-items:center;gap:14px;border:1px solid var(--line);padding:16px;margin:0 0 6px;cursor:pointer;user-select:none}
.box{width:26px;height:26px;border:2px solid var(--faint);flex:0 0 26px;display:grid;place-items:center}
.check.busy .box{border-color:var(--blue);border-top-color:transparent;border-radius:50%;animation:spin .8s linear infinite}
.check.done .box{border-color:var(--ok);background:var(--ok)}
.check.done .box:after{content:"";width:7px;height:12px;border:solid #fff;border-width:0 3px 3px 0;transform:rotate(45deg) translate(-1px,-1px)}
@keyframes spin{to{transform:rotate(360deg)}}
.promo-big{border-top:1px solid var(--line);padding:24px 32px;background:var(--soft)}
.promo-big h2{font-size:21px;margin:6px 0 8px}.promo-big p{margin:0 0 14px;color:var(--sub);font-size:15px}
/* tableau de bord */
.dash{padding:34px 0 60px}
.dash h1{font-size:30px;margin:0 0 6px}
.state{display:flex;align-items:center;gap:12px;flex-wrap:wrap;justify-content:space-between;border:1px solid var(--line);padding:14px 16px;margin:22px 0}
.pill{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:4px 8px;background:var(--soft);color:var(--sub)}
.pill.ok{color:var(--ok);background:color-mix(in srgb,var(--ok) 12%,transparent)}
.pill.warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 14%,transparent)}
.pill.red{color:var(--red);background:color-mix(in srgb,var(--red) 12%,transparent)}
.pill.blue{color:var(--blue);background:color-mix(in srgb,var(--blue) 12%,transparent)}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);border-top:2px solid var(--ink);margin:0 0 34px}
.kpi{padding:16px 14px 18px 0;border-right:1px solid var(--line);margin-right:14px}.kpi:last-child{border-right:0}
.kpi b{display:block;font-size:30px;letter-spacing:-.02em}.kpi span{font-size:13px;color:var(--sub)}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:0 0 18px;overflow-x:auto}
.tabs a{padding:10px 14px;text-decoration:none;color:var(--sub);font-size:14px;border-bottom:2px solid transparent;white-space:nowrap}
.tabs a.on{color:var(--ink);border-bottom-color:var(--blue);font-weight:600}
table.t{width:100%;border-collapse:collapse;font-size:14px}
table.t th{text-align:left;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--faint);padding:10px 8px;border-bottom:1px solid var(--line)}
table.t td{padding:12px 8px;border-bottom:1px solid var(--line);vertical-align:top}
table.t td.who b{display:block}table.t td.who span{color:var(--faint);font-size:13px;word-break:break-all}
.acts{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}.acts form{margin:0}
.empty{padding:34px;text-align:center;color:var(--faint);border:1px dashed var(--line)}
.row-form{display:flex;gap:8px;flex-wrap:wrap;margin:0 0 16px}.row-form input{flex:1;min-width:220px}
.boxes{display:flex;gap:8px;flex-wrap:wrap}
@media (max-width:900px){.hero-grid,.split{grid-template-columns:1fr}.steps,.feats{grid-template-columns:1fr}.step{border-right:0;margin:0;border-bottom:1px solid var(--line)}
.kpis{grid-template-columns:repeat(3,1fr)}.nav .hide-m{display:none}form.lead{grid-template-columns:1fr}
table.t .hide-m{display:none}}
@media (max-width:520px){.kpis{grid-template-columns:repeat(2,1fr)}.panel-b,.promo-big{padding:24px 20px}}
CSS;
}
