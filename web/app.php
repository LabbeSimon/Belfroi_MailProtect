<?php
/**
 * Tableau de bord Belfroi Mail Protect (connexion Rayor Connect).
 * Les actions sont déposées dans la table `jobs` ; le service root les exécute en ~3 s.
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/lib-apercu.php';
bmp_session();

$boxes = bmp_user_boxes();
if (!$boxes) {
    if (!empty($_SESSION['bmp_email'])) {
        bmp_head('Accès refusé — Belfroi Mail Protect', '', false);
        echo '<header class="top"><div class="wrap top-in">' . bmp_logo() . '</div></header><main class="center"><div class="panel"><div class="panel-b">'
            . '<div class="eyebrow">Espace client</div><h1>Aucune boîte protégée</h1><p>Le compte <b>' . e($_SESSION['bmp_email'])
            . '</b> n’a pas encore de boîte protégée par Belfroi Mail Protect.</p><p><a class="btn" href="/#acces">Demander l’accès</a> '
            . '<a class="btn line" href="/logout">Changer de compte</a></p></div></div></main>';
        bmp_foot();
        exit;
    }
    header('Location: /login?next=/app');
    exit;
}

$box = in_array($_GET['box'] ?? '', $boxes, true) ? $_GET['box'] : $boxes[0];
$tab = in_array($_GET['tab'] ?? '', ['quarantaine', 'activite', 'listes', 'reglages'], true) ? $_GET['tab'] : 'quarantaine';
$self = '/app?box=' . rawurlencode($box) . '&tab=' . $tab;

/* ---------------------------------------------------------------- actions */
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!bmp_check_csrf()) {
        bmp_flash('La page a expiré, recommencez.');
    } else {
        $a = (string) ($_POST['a'] ?? '');
        $arg = trim((string) ($_POST['arg'] ?? ''));
        $msgs = [
            'release' => 'Message en cours de livraison dans la boîte de réception.',
            'allow' => 'Expéditeur autorisé : ses messages retenus sont délivrés.',
            'block' => 'Expéditeur bloqué : ses prochains messages resteront en quarantaine.',
            'forget' => 'Expéditeur retiré de la liste.',
            'allow_domain' => 'Domaine autorisé.',
            'block_domain' => 'Domaine bloqué.',
            'forget_domain' => 'Domaine retiré de la liste.',
        ];
        if ($a === 'mode') {
            bmp_set_setting('mode', $arg === 'observe' ? 'observe' : 'protect');
            bmp_flash($arg === 'observe' ? 'Mode observation : plus rien n’est retenu, tout est noté.' : 'Protection activée.');
        } elseif ($a === 'add') {
            $v = strtolower($arg);
            $kind = ($_POST['kind'] ?? '') === 'block' ? 'block' : 'allow';
            if (preg_match('/^@?[a-z0-9.-]+\.[a-z]{2,}$/', $v) && !str_contains(ltrim($v, '@'), '@')) {
                bmp_q('INSERT INTO jobs(mailbox, action, arg) VALUES (?,?,?)', [$box, $kind . '_domain', ltrim($v, '@')]);
                bmp_flash($msgs[$kind . '_domain']);
            } elseif (filter_var($v, FILTER_VALIDATE_EMAIL)) {
                bmp_q('INSERT INTO jobs(mailbox, action, arg) VALUES (?,?,?)', [$box, $kind, $v]);
                bmp_flash($msgs[$kind]);
            } else {
                bmp_flash('Saisissez une adresse (nom@domaine.fr) ou un domaine (@domaine.fr).');
            }
        } elseif (isset($msgs[$a]) && $arg !== '') {
            bmp_q('INSERT INTO jobs(mailbox, action, arg) VALUES (?,?,?)', [$box, $a, $arg]);
            bmp_flash($msgs[$a]);
        }
    }
    header('Location: ' . $self);
    exit;
}

/* ---------------------------------------------------------------- données */
$k = fn(string $where, string $since = '-7 days') => (int) (bmp_one("SELECT COUNT(*) n FROM messages WHERE mailbox = ? AND ts > datetime('now', ?) AND $where", [$box, $since])['n'] ?? 0);
$kpi = [
    'Reçus' => $k('1'),
    'Délivrés' => $k("status = 'delivered'"),
    'Retenus' => $k("status IN ('quarantined','released')"),
    'Défis envoyés' => (int) (bmp_one("SELECT COUNT(*) n FROM challenges WHERE mailbox = ? AND sent_at > datetime('now','-7 days')", [$box])['n'] ?? 0),
    'Défis réussis' => (int) (bmp_one("SELECT COUNT(*) n FROM challenges WHERE mailbox = ? AND solved_at > datetime('now','-7 days')", [$box])['n'] ?? 0),
    'Usurpations' => $k("reason = 'spoof'"),
    'Spams bloqués' => $k("reason = 'spam'"),
];
$pending = (int) (bmp_one("SELECT COUNT(*) n FROM jobs WHERE mailbox = ? AND status = 'pending'", [$box])['n'] ?? 0);
$mode = bmp_setting('mode', 'protect');
$siteOk = bmp_setting('https_ok') === '1';
$active = $mode === 'protect' && $siteOk;
$reasonLbl = ['unknown' => ['Inconnu', 'blue'], 'spoof' => ['Usurpation', 'red'], 'blocked' => ['Bloqué', 'red'], 'spam' => ['Spam', 'red'],
    'known' => ['Connu', 'ok'], 'automated' => ['Automatique', ''], 'bounce' => ['Retour', '']];
$statusLbl = ['delivered' => ['Délivré', 'ok'], 'quarantined' => ['Retenu', 'warn'], 'released' => ['Libéré', 'blue'], 'observed' => ['Observé', '']];
$flash = bmp_flash();

/* ---------------------------------------------------------------- aperçu d'un message retenu */
$open = null;
$pv = null;
$pvWait = false;
if ($tab === 'quarantaine' && isset($_GET['m'])) {
    $open = bmp_held_message((int) $_GET['m'], $box);
    if (!$open) {
        $flash = 'Ce message n’est plus en quarantaine.';
    } else {
        // Ouvrir l'aperçu ne libère pas le message et ne le marque pas comme lu : le service lit le fichier seul.
        if (bmp_preview_needed($open, isset($_GET['retry']))) {
            bmp_request_preview((int) $open['id'], $box);
            $open = bmp_held_message((int) $open['id'], $box);
        }
        $pv = $open ? bmp_preview_data($open) : null;
        $pvWait = $open && ($open['p_state'] ?? '') === 'pending' && (int) ($open['p_age'] ?? 0) < BMP_PREVIEW_STALE;
    }
}
$pvView = ($pv && is_string($pv['html'] ?? null) && $pv['html'] !== '' && ($_GET['vue'] ?? '') === 'html') ? 'html' : 'text';
$pvUrl = $open ? $self . '&m=' . (int) $open['id'] : '';

bmp_head('Tableau de bord — Belfroi Mail Protect', '', false, $open ? 'pv-open' : '');
echo '<style>' . bmp_preview_css() . '</style>';
if ($pvWait) {
    echo '<meta http-equiv="refresh" content="1;url=' . e($pvUrl . ($pvView === 'html' ? '&vue=html' : '') . '#apercu') . '">';
} elseif ($pending > 0 && !$open) {
    echo '<meta http-equiv="refresh" content="3">';
}
$tabUrl = fn(string $t) => '/app?box=' . rawurlencode($box) . '&tab=' . $t;
$csrf = e(bmp_csrf());
$btn = function (string $a, string $arg, string $label, string $cls = 'line') use ($csrf, $self): string {
    return '<form method="post" action="' . e($self) . '"><input type="hidden" name="csrf" value="' . $csrf . '">'
        . '<input type="hidden" name="a" value="' . e($a) . '"><input type="hidden" name="arg" value="' . e($arg) . '">'
        . '<button class="btn small ' . $cls . '" type="submit">' . e($label) . '</button></form>';
};
$pill = fn(array $l) => '<span class="pill ' . $l[1] . '">' . e($l[0]) . '</span>';
?>
<header class="top">
  <div class="wrap top-in">
    <?= bmp_logo() ?>
    <nav class="nav"><span class="hide-m note"><?= e($_SESSION['bmp_email']) ?></span><a href="/logout">Déconnexion</a></nav>
  </div>
</header>
<main class="wrap dash">
  <div class="eyebrow">Tableau de bord</div>
  <h1><?= e($box) ?></h1>
  <?php if (count($boxes) > 1): ?>
    <div class="boxes" style="margin-top:12px;display:flex;flex-wrap:wrap;gap:8px"><?php foreach ($boxes as $b): ?>
      <?php $nq = (int) (bmp_one("SELECT COUNT(*) n FROM messages WHERE mailbox = ? AND status = 'quarantined' AND ts > datetime('now','-30 days')", [$b])['n'] ?? 0); ?>
      <a class="btn small <?= $b === $box ? '' : 'line' ?>" href="/app?box=<?= e(rawurlencode($b)) ?>&tab=<?= e($tab) ?>" title="<?= $nq ?> message(s) en quarantaine (30 j)"><?= e($b) ?><?php if ($nq): ?> <span class="pill warn" style="margin-left:6px"><?= $nq ?></span><?php endif; ?></a>
    <?php endforeach; ?></div>
  <?php endif; ?>

  <div class="state">
    <div>
      <?php if ($active): ?><span class="pill ok">Protection active</span>
      <?php elseif ($mode === 'observe'): ?><span class="pill warn">Mode observation</span>
      <?php else: ?><span class="pill warn">En attente du site</span><?php endif; ?>
      <span class="note" style="margin-left:8px">
        <?= $active ? 'Les inconnus sont mis en quarantaine et reçoivent une demande de confirmation.'
            : ($mode === 'observe' ? 'Tout est livré normalement ; on note ce qui aurait été retenu.' : 'Le site public ne répond pas encore : tout est livré, rien n’est retenu.') ?>
      </span>
    </div>
    <?php if ($pending): ?><span class="pill blue"><?= $pending ?> action(s) en cours…</span><?php endif; ?>
  </div>
  <?php if ($flash): ?><div class="flash"><?= e($flash) ?></div><?php endif; ?>

  <div class="kpis">
    <?php foreach ($kpi as $label => $n): ?><div class="kpi"><b><?= $n ?></b><span><?= e($label) ?> · 7 j</span></div><?php endforeach; ?>
  </div>

  <nav class="tabs">
    <?php foreach (['quarantaine' => 'Quarantaine', 'activite' => 'Activité', 'listes' => 'Expéditeurs', 'reglages' => 'Réglages'] as $t => $l): ?>
      <a class="<?= $tab === $t ? 'on' : '' ?>" href="<?= e($tabUrl($t)) ?>"><?= e($l) ?></a>
    <?php endforeach; ?>
  </nav>

<?php if ($tab === 'quarantaine'):
    $rows = bmp_all("SELECT m.*, c.status AS ch_status, p.snippet FROM messages m LEFT JOIN challenges c ON c.id = m.challenge_id
                     LEFT JOIN previews p ON p.msg_id = m.id
                     WHERE m.mailbox = ? AND m.status = 'quarantined' ORDER BY m.id DESC LIMIT 200", [$box]); ?>
  <p class="note" style="margin:0 0 14px">Les messages retenus sont aussi dans le dossier <b>Quarantaine</b> de votre messagerie. Rien n’est supprimé. Touchez un message pour en voir un aperçu sans risque.</p>
  <?php if (!$rows): ?><div class="empty">Aucun message en quarantaine.</div><?php else: ?>
  <ul class="ql">
    <?php foreach ($rows as $r):
        $chs = ['pending' => 'défi à envoyer', 'sent' => 'défi envoyé', 'error' => 'défi en échec', 'expired' => 'défi expiré'][$r['ch_status'] ?? ''] ?? ''; ?>
      <li class="qi<?= $open && (int) $open['id'] === (int) $r['id'] ? ' on' : '' ?>">
        <a class="qi-main" href="<?= e($self . '&m=' . (int) $r['id'] . '#apercu') ?>">
          <span class="qi-top"><b class="qi-who"><?= e($r['sender_name'] ?: $r['sender']) ?></b><span class="qi-when"><?= e(bmp_when($r['ts'])) ?></span></span>
          <span class="qi-addr"><?= e($r['sender']) ?></span>
          <span class="qi-subj"><?= e($r['subject'] ?: '(sans objet)') ?></span>
          <?php if (!empty($r['snippet'])): ?><span class="qi-snip"><?= e($r['snippet']) ?></span><?php endif; ?>
          <span class="qi-tags"><?= $pill($reasonLbl[$r['reason']] ?? [$r['reason'], '']) ?><?php if ($chs): ?><span class="note"><?= e($chs) ?></span><?php endif; ?></span>
        </a>
        <div class="acts qi-acts">
          <?= $btn('release', (string) $r['id'], 'Délivrer', '') ?>
          <?= $btn('allow', $r['sender'], 'Autoriser') ?>
          <?= $btn('block', $r['sender'], 'Bloquer', 'line') ?>
        </div>
      </li>
    <?php endforeach; ?>
  </ul>
  <?php endif; ?>

<?php elseif ($tab === 'activite'):
    $rows = bmp_all('SELECT * FROM messages WHERE mailbox = ? ORDER BY id DESC LIMIT 150', [$box]); ?>
  <?php if (!$rows): ?><div class="empty">Aucun message analysé pour l’instant.</div><?php else: ?>
  <table class="t">
    <thead><tr><th>Expéditeur</th><th class="hide-m">Objet</th><th>Décision</th><th class="hide-m">Authentification</th><th class="hide-m">Reçu</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $r): ?>
      <tr>
        <td class="who"><b><?= e($r['sender_name'] ?: $r['sender']) ?></b><span><?= e($r['sender']) ?></span></td>
        <td class="hide-m"><?= e($r['subject'] ?: '(sans objet)') ?></td>
        <td><?= $pill($statusLbl[$r['status']] ?? [$r['status'], '']) ?> <?= $pill($reasonLbl[$r['reason']] ?? [$r['reason'], '']) ?></td>
        <td class="hide-m"><?= $pill(['pass' => ['Vérifiée', 'ok'], 'fail' => ['Échec', 'red'], 'none' => ['Absente', '']][$r['auth']] ?? [$r['auth'], '']) ?></td>
        <td class="hide-m note"><?= e(bmp_when($r['ts'])) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>

<?php elseif ($tab === 'listes'):
    $q = trim((string) ($_GET['q'] ?? ''));
    $senders = bmp_all("SELECT * FROM senders WHERE mailbox = ? AND (? = '' OR addr LIKE '%' || ? || '%') ORDER BY kind DESC, created_at DESC LIMIT 300", [$box, $q, $q]);
    $domains = bmp_all('SELECT * FROM domains WHERE mailbox = ? ORDER BY kind DESC, domain', [$box]);
    $nAllow = (int) (bmp_one("SELECT COUNT(*) n FROM senders WHERE mailbox = ? AND kind = 'allow'", [$box])['n'] ?? 0);
    $nBlock = (int) (bmp_one("SELECT COUNT(*) n FROM senders WHERE mailbox = ? AND kind = 'block'", [$box])['n'] ?? 0); ?>
  <form class="row-form" method="post" action="<?= e($self) ?>">
    <input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="a" value="add">
    <input type="text" name="arg" placeholder="nom@domaine.fr ou @domaine.fr" required aria-label="Adresse ou domaine">
    <select name="kind" aria-label="Type" style="width:auto"><option value="allow">Autoriser</option><option value="block">Bloquer</option></select>
    <button class="btn" type="submit">Ajouter</button>
  </form>
  <p class="note" style="margin:0 0 18px"><?= $nAllow ?> expéditeurs autorisés (appris depuis vos messages envoyés et votre boîte), <?= $nBlock ?> bloqués.</p>
  <?php if ($domains): ?>
  <table class="t" style="margin-bottom:26px"><thead><tr><th>Domaine</th><th>Statut</th><th></th></tr></thead><tbody>
    <?php foreach ($domains as $d): ?><tr><td>@<?= e($d['domain']) ?></td><td><?= $pill($d['kind'] === 'allow' ? ['Autorisé', 'ok'] : ['Bloqué', 'red']) ?></td>
      <td><div class="acts"><?= $btn('forget_domain', $d['domain'], 'Retirer') ?></div></td></tr><?php endforeach; ?>
  </tbody></table>
  <?php endif; ?>
  <form method="get" action="/app" class="row-form"><input type="hidden" name="box" value="<?= e($box) ?>"><input type="hidden" name="tab" value="listes">
    <input type="text" name="q" value="<?= e($q) ?>" placeholder="Rechercher une adresse" aria-label="Rechercher"><button class="btn line" type="submit">Rechercher</button></form>
  <table class="t"><thead><tr><th>Adresse</th><th>Statut</th><th class="hide-m">Origine</th><th></th></tr></thead><tbody>
    <?php foreach ($senders as $s): ?><tr><td style="word-break:break-all"><?= e($s['addr']) ?></td>
      <td><?= $pill($s['kind'] === 'allow' ? ['Autorisé', 'ok'] : ['Bloqué', 'red']) ?></td>
      <td class="hide-m note"><?= e($s['source']) ?></td>
      <td><div class="acts"><?php if ($s['kind'] === 'allow'): ?><?= $btn('block', $s['addr'], 'Bloquer') ?><?php else: ?><?= $btn('allow', $s['addr'], 'Autoriser') ?><?php endif; ?><?= $btn('forget', $s['addr'], 'Retirer') ?></div></td></tr>
    <?php endforeach; ?>
  </tbody></table>

<?php else: ?>
  <div style="max-width:720px">
    <h2 style="font-size:20px;margin:6px 0 10px">Mode de fonctionnement</h2>
    <p class="note" style="font-size:15px">En <b>protection</b>, les inconnus sont mis en quarantaine et reçoivent une demande de confirmation. En <b>observation</b>, tout est livré normalement et le tableau de bord montre ce qui aurait été retenu.</p>
    <div class="acts" style="justify-content:flex-start;margin:14px 0 30px">
      <?= $btn('mode', 'protect', 'Protection', $mode === 'protect' ? '' : 'line') ?>
      <?= $btn('mode', 'observe', 'Observation', $mode === 'observe' ? '' : 'line') ?>
    </div>
    <h2 style="font-size:20px;margin:6px 0 10px">Règles appliquées</h2>
    <ul class="list">
      <li>Vos correspondants (messages envoyés, messages déjà rangés) et les domaines de confiance passent directement.</li>
      <li>Newsletters, notifications et robots passent sans confirmation : ils suivent votre tri habituel.</li>
      <li>Un inconnu authentifié est retenu et reçoit une demande de confirmation (une par expéditeur, valable <?= bmp_challenge_days() ?> jours).</li>
      <li>Un inconnu non authentifié, ou un message qui usurpe un domaine, est retenu sans demande de confirmation.</li>
      <li>Le spam détecté continue d’aller dans « Indésirables », comme avant.</li>
      <li>Récapitulatif des messages retenus chaque jour à <?= (int) bmp_cfg('digest_hour', 9) ?> h, s’il y en a.</li>
    </ul>
  </div>
<?php endif; ?>
</main>
<?php if ($open):
    $h = $pv['headers'] ?? [];
    $chs = ['pending' => 'défi à envoyer', 'sent' => 'défi envoyé', 'error' => 'défi en échec', 'expired' => 'défi expiré'];
    $ch = $open['challenge_id'] ? (bmp_one('SELECT status FROM challenges WHERE id = ?', [(int) $open['challenge_id']])['status'] ?? '') : '';
    $fromName = $h['from_name'] ?? ($open['sender_name'] ?? '');
    $fromAddr = $h['from_addr'] ?? ($open['sender'] ?? '');
    $links = $pv['links'] ?? [];
    $atts = $pv['attachments'] ?? [];
    $bl = $pv['blocked'] ?? [];
    $remote = (int) ($bl['remote_images'] ?? 0) + (int) ($bl['trackers'] ?? 0) + (int) ($bl['remote_css'] ?? 0); ?>
<a class="pv-veil" href="<?= e($self) ?>" aria-label="Fermer l’aperçu" tabindex="-1"></a>
<section class="pv" id="apercu" role="dialog" aria-modal="true" aria-labelledby="pv-t">
  <div class="pv-bar">
    <a class="pv-x" href="<?= e($self) ?>">← Quarantaine</a>
    <?= $pill($reasonLbl[$open['reason']] ?? [$open['reason'], '']) ?>
  </div>
  <div class="pv-b">
    <h2 id="pv-t"><?= e(($h['subject'] ?? '') ?: ($open['subject'] ?: '(sans objet)')) ?></h2>
    <div class="pv-from"><?php if ($fromName !== ''): ?><b><?= e($fromName) ?></b> <?php endif; ?><span class="addr">&lt;<?= bmp_pv_addr((string) $fromAddr) ?>&gt;</span></div>
    <div class="note" style="margin-top:4px"><?= e(bmp_when($open['ts'])) ?> · <?= e(bmp_pv_reason((string) $open['reason'])) ?><?php if (isset($chs[$ch])): ?> · <?= e($chs[$ch]) ?><?php endif; ?></div>
    <?php if ($pv): ?>
      <div class="pv-auth"><?= bmp_pv_auth('SPF', (string) ($pv['auth']['spf'] ?? 'unknown')) ?><?= bmp_pv_auth('DKIM', (string) ($pv['auth']['dkim'] ?? 'unknown')) ?><?= bmp_pv_auth('DMARC', (string) ($pv['auth']['dmarc'] ?? 'unknown')) ?>
        <?php if (isset($pv['spam']['score'])): ?><span class="pill <?= (float) $pv['spam']['score'] >= 6 ? 'red' : ((float) $pv['spam']['score'] >= 3 ? 'warn' : '') ?>">Score <?= e(number_format((float) $pv['spam']['score'], 1, ',', ' ')) ?></span><?php endif; ?></div>
      <?php if (!empty($pv['warnings'])): ?><ul class="pv-warn"><?php foreach ($pv['warnings'] as $w): ?><li class="<?= e((string) ($w['level'] ?? 'info')) ?>"><?= e((string) ($w['text'] ?? '')) ?></li><?php endforeach; ?></ul><?php endif; ?>

      <nav class="pv-switch" aria-label="Affichage du message">
        <a class="<?= $pvView === 'text' ? 'on' : '' ?>" href="<?= e($pvUrl . '#apercu') ?>">Texte brut</a>
        <?php if (is_string($pv['html'] ?? null) && $pv['html'] !== ''): ?><a class="<?= $pvView === 'html' ? 'on' : '' ?>" href="<?= e($pvUrl . '&vue=html#apercu') ?>">Afficher la mise en forme</a><?php endif; ?>
      </nav>
      <?php if ($pvView === 'html'): ?>
        <p class="note" style="margin:0 0 8px">Version nettoyée : scripts, formulaires et ressources distantes retirés. Liens désactivés : touchez-en un pour voir sa vraie adresse, puis ouvrez-le depuis la liste « Liens ».</p>
        <iframe class="pv-frame" sandbox="" referrerpolicy="no-referrer" title="Message mis en forme (version nettoyée, sans scripts)" src="<?= e('/apercu?box=' . rawurlencode($box) . '&m=' . (int) $open['id']) ?>"></iframe>
      <?php elseif (($pv['text'] ?? '') !== ''): ?>
        <pre class="pv-text"><?= e((string) $pv['text']) ?></pre>
        <?php if (($pv['text_source'] ?? '') === 'html'): ?><p class="note">Texte extrait de la version mise en forme (le message n’a pas de version texte).</p><?php endif; ?>
      <?php else: ?>
        <div class="pv-wait"><?= !empty($pv['encrypted']) ? 'Message chiffré : contenu illisible.' : 'Ce message n’a pas de texte.' ?></div>
      <?php endif; ?>
      <?php if (!empty($pv['text_truncated']) || !empty($pv['html_truncated'])): ?><p class="note">Message long : l’aperçu est tronqué.</p><?php endif; ?>
      <?php if ($remote): ?><p class="note"><b><?= $remote ?> image(s) ou ressource(s) distante(s) non chargée(s)</b><?= !empty($bl['trackers']) ? ', dont ' . (int) $bl['trackers'] . ' pixel(s) espion(s)' : '' ?>. Elles ne sont pas proposées au chargement, même via le serveur : les charger confirmerait à l’expéditeur que votre adresse est active et que vous avez ouvert son message. Délivrez le message si vous lui faites confiance.</p><?php endif; ?>

      <?php if ($links): ?>
      <div class="pv-sec"><h3>Liens (<?= count($links) ?>)</h3>
        <ol class="pv-links">
          <?php foreach ($links as $l): $warn = $l['warnings'] ?? []; ?>
            <li value="<?= (int) ($l['n'] ?? 0) ?>" class="<?= $warn || ($l['kind'] ?? '') === 'blocked' ? 'bad' : '' ?>">
              <div class="lt"><?= e(($l['text'] ?? '') !== '' ? (string) $l['text'] : '(lien sans texte)') ?></div>
              <?php if (($l['kind'] ?? '') === 'web'): ?>
                <div>Domaine réel : <?= bmp_pv_domain($l) ?><?= !empty($l['http']) ? ' <span class="pill warn">non chiffré</span>' : '' ?></div>
                <code class="pv-url"><?= e((string) $l['url']) ?></code>
                <?php foreach ($warn as $w): ?><div class="pv-lw"><?= e((string) $w) ?></div><?php endforeach; ?>
                <button type="button" class="btn small line pv-open" data-url="<?= e((string) $l['url']) ?>" data-dom="<?= e((string) ($l['domain'] ?? '')) ?>">Ouvrir…</button>
              <?php elseif (($l['kind'] ?? '') === 'blocked'): ?>
                <div class="pv-lw"><?= e(ucfirst((string) ($l['reason'] ?? 'lien neutralisé'))) ?></div>
                <code class="pv-url"><?= e((string) $l['url']) ?></code>
              <?php else: ?>
                <code class="pv-url"><?= e((string) $l['url']) ?></code>
              <?php endif; ?>
            </li>
          <?php endforeach; ?>
        </ol>
      </div>
      <?php endif; ?>

      <?php if ($atts): ?>
      <div class="pv-sec"><h3>Pièces jointes (<?= count($atts) ?>)</h3>
        <ul class="pv-att">
          <?php foreach ($atts as $a): ?>
            <li class="<?= e((string) ($a['level'] ?? '')) ?>"><b><?= e((string) ($a['name'] ?? '')) ?></b> <span class="note"><?= e((string) ($a['type'] ?? '')) ?> · <?= e(bmp_pv_size((int) ($a['size'] ?? 0))) ?></span>
              <?php foreach ($a['alerts'] ?? [] as $al): ?><span class="al <?= e((string) ($al['level'] ?? '')) ?>"><?= e((string) ($al['text'] ?? '')) ?></span><?php endforeach; ?></li>
          <?php endforeach; ?>
        </ul>
        <p class="note">Les pièces jointes ne sont jamais téléchargeables depuis l’aperçu. Délivrez le message pour y accéder depuis votre messagerie.</p>
      </div>
      <?php endif; ?>

      <div class="pv-sec"><h3>Expéditeur et authentification</h3>
        <dl class="pv-kv">
          <dt>Nom affiché</dt><dd><?= e($fromName !== '' ? (string) $fromName : '—') ?></dd>
          <dt>Adresse réelle</dt><dd><?= bmp_pv_addr((string) $fromAddr) ?></dd>
          <dt>Return-Path</dt><dd><?= ($h['return_path'] ?? '') !== '' ? bmp_pv_addr((string) $h['return_path']) : '—' ?></dd>
          <?php if (!empty($h['reply_to'])): ?><dt>Répondre à</dt><dd><?= implode(', ', array_map(fn($a) => bmp_pv_addr((string) $a), (array) $h['reply_to'])) ?></dd><?php endif; ?>
          <dt>SPF · DKIM · DMARC</dt><dd><?= e(implode(' · ', [(string) ($pv['auth']['spf'] ?? '?'), (string) ($pv['auth']['dkim'] ?? '?'), (string) ($pv['auth']['dmarc'] ?? '?')])) ?></dd>
          <dt>rspamd</dt><dd><?php if (isset($pv['spam']['score'])): ?><?= e(number_format((float) $pv['spam']['score'], 2, ',', ' ')) ?> / <?= e(number_format((float) ($pv['spam']['threshold'] ?? 0), 0, ',', ' ')) ?>
            <?php if (!empty($pv['spam']['symbols'])): ?><ul class="pv-syms"><?php foreach ($pv['spam']['symbols'] as $sy): ?><li><?= e((string) $sy['name']) ?> (+<?= e(number_format((float) $sy['weight'], 1, ',', ' ')) ?>)<?= !empty($sy['text']) ? ' : ' . e((string) $sy['text']) : '' ?></li><?php endforeach; ?></ul><?php endif; ?>
            <?php else: ?>non analysé<?php endif; ?></dd>
          <dt>Motif Belfroi</dt><dd><?= e(bmp_pv_reason((string) $open['reason'])) ?> (authentification : <?= e(['pass' => 'vérifiée', 'fail' => 'en échec', 'none' => 'absente'][$open['auth']] ?? (string) $open['auth']) ?>)</dd>
        </dl>
        <details class="pv-tech"><summary>Autres en-têtes</summary>
          <dl class="pv-kv">
            <dt>À</dt><dd><?= e((string) ($h['to'] ?? '')) ?></dd>
            <?php if (!empty($h['cc'])): ?><dt>Cc</dt><dd><?= e((string) $h['cc']) ?></dd><?php endif; ?>
            <dt>Date</dt><dd><?= e((string) ($h['date'] ?? '')) ?></dd>
            <dt>Message-ID</dt><dd><?= e((string) ($h['message_id'] ?? '')) ?></dd>
          </dl>
        </details>
      </div>
    <?php elseif ($pvWait): ?>
      <div class="pv-wait">Préparation de l’aperçu…</div>
    <?php else:
        $why = ['missing' => 'Message introuvable dans le dossier Quarantaine : il a peut-être été déplacé ou supprimé depuis la messagerie.',
                'error' => 'L’aperçu n’a pas pu être préparé' . (!empty($open['p_error']) ? ' (' . $open['p_error'] . ')' : '') . '.',
                'pending' => 'Le service d’aperçu ne répond pas pour l’instant.'][$open['p_state'] ?? ''] ?? 'Aperçu indisponible.'; ?>
      <div class="pv-wait"><?= e($why) ?><br><a class="btn small line" style="margin-top:12px" href="<?= e($pvUrl . '&retry=1#apercu') ?>">Réessayer</a></div>
    <?php endif; ?>
  </div>
  <div class="pv-acts">
    <?= $btn('release', (string) $open['id'], 'Délivrer', '') ?>
    <?= $btn('allow', (string) $open['sender'], 'Autoriser') ?>
    <?= $btn('block', (string) $open['sender'], 'Bloquer', 'line') ?>
  </div>
</section>
<script>
(function () {
  // Liens d'un message en quarantaine : jamais suivis directement, toujours après confirmation.
  document.addEventListener('click', function (ev) {
    var b = ev.target.closest ? ev.target.closest('.pv-open') : null;
    if (!b) return;
    var u = b.getAttribute('data-url') || '', d = b.getAttribute('data-dom') || '';
    if (!/^https?:\/\//i.test(u)) return;
    if (window.confirm('Ce lien vient d’un message en quarantaine.\n\nDomaine réel : ' + d + '\n\nAdresse complète :\n' + u + '\n\nL’ouvrir dans un nouvel onglet ?')) {
      window.open(u, '_blank', 'noopener,noreferrer');
    }
  });
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') location.href = <?= json_encode($self, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>; });
})();
</script>
<?php endif; ?>
<?php bmp_foot();
