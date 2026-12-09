<?php
/**
 * Page de défi : l'expéditeur inconnu prouve qu'il est humain.
 *
 * Un GET ne valide jamais rien : les scanners de liens (Outlook Safe Links,
 * antivirus) ouvrent les URL des mails. La validation exige un POST avec le
 * jeton CSRF de session + une preuve de travail calculée par le navigateur
 * + un délai humain minimal depuis l'affichage.
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';
bmp_session();

$token = preg_replace('/[^A-Za-z0-9_-]/', '', (string) ($_GET['t'] ?? $_POST['t'] ?? ''));
$ch = $token !== '' ? bmp_one('SELECT * FROM challenges WHERE token = ?', [$token]) : null;
$state = 'invalid';
if ($ch) {
    if (in_array($ch['status'], ['solved', 'done'], true)) {
        $state = 'done';
    } elseif ($ch['status'] === 'expired' || strtotime($ch['created_at'] . ' UTC') < time() - bmp_challenge_days() * 86400) {
        $state = 'expired';
    } elseif (in_array($ch['status'], ['pending', 'sent', 'error'], true)) {
        $state = 'open';
    }
}

$error = null;
if ($state === 'open' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $pow = $_SESSION['pow'][$token] ?? null;
    $nonce = (string) ($_POST['nonce'] ?? '');
    $okPow = false;
    if ($pow && preg_match('/^\d{1,12}$/', $nonce)) {
        $h = hash('sha256', $pow['salt'] . $nonce, true);
        $bits = 0;
        foreach (str_split($h) as $byte) {
            $b = ord($byte);
            if ($b === 0) { $bits += 8; continue; }
            $bits += 7 - (int) floor(log($b, 2));
            break;
        }
        $okPow = $bits >= POW_BITS && (microtime(true) - $pow['t']) >= 1.2;
    }
    if (!bmp_check_csrf() || !$okPow) {
        $error = 'La vérification n’a pas abouti. Rechargez la page et réessayez.';
    } else {
        bmp_q("UPDATE challenges SET status = 'solved', solved_at = datetime('now') WHERE id = ? AND status IN ('pending','sent','error')", [(int) $ch['id']]);
        unset($_SESSION['pow'][$token]);
        $state = 'solved';
    }
}

if ($state === 'open') {
    $salt = bin2hex(random_bytes(12));
    $_SESSION['pow'][$token] = ['salt' => $salt, 't' => microtime(true)];
}

bmp_head('Confirmez votre message — Belfroi Mail Protect', '', false);
?>
<header class="top"><div class="wrap top-in"><?= bmp_logo() ?></div></header>
<main class="center">
  <div class="panel">
<?php if ($state === 'open'): ?>
    <div class="panel-b">
      <div class="eyebrow">Message en attente</div>
      <h1>Confirmez que vous êtes une personne</h1>
      <p>La boîte de votre destinataire est protégée contre le spam. Une seule confirmation suffit : vos prochains messages arriveront directement.</p>
      <div class="meta">
        De : <b><?= e($ch['sender']) ?></b><br>
        Pour : <b><?= e($ch['mailbox']) ?></b>
        <?php if (trim((string) $ch['subject']) !== ''): ?><br>Objet : <b><?= e($ch['subject']) ?></b><?php endif; ?>
      </div>
      <?php if ($error): ?><div class="flash err"><?= e($error) ?></div><?php endif; ?>
      <form method="post" action="/c/<?= e($token) ?>" id="f">
        <input type="hidden" name="t" value="<?= e($token) ?>">
        <input type="hidden" name="csrf" value="<?= e(bmp_csrf()) ?>">
        <input type="hidden" name="nonce" id="nonce" value="">
        <div class="check" id="chk" role="button" tabindex="0" aria-live="polite">
          <span class="box" aria-hidden="true"></span>
          <span id="lbl"><b>Je ne suis pas un robot</b> — délivrer mon message</span>
        </div>
        <noscript><p class="note">JavaScript est nécessaire pour cette vérification.</p></noscript>
      </form>
      <p class="note" style="margin-top:12px">Aucune donnée n’est collectée sur cette page en dehors de la confirmation elle-même.</p>
    </div>
    <script>
    (function () {
      var salt = <?= json_encode($salt) ?>, bits = <?= POW_BITS ?>, chk = document.getElementById('chk'), busy = false;
      function zeros(buf) {
        var n = 0, a = new Uint8Array(buf);
        for (var i = 0; i < a.length; i++) { if (a[i] === 0) { n += 8; continue; } n += Math.clz32(a[i]) - 24; break; }
        return n;
      }
      async function solve() {
        var enc = new TextEncoder(), i = 0;
        for (;;) {
          for (var k = 0; k < 2000; k++, i++) {
            var h = await crypto.subtle.digest('SHA-256', enc.encode(salt + i));
            if (zeros(h) >= bits) return i;
          }
          await new Promise(function (r) { setTimeout(r, 0); });
        }
      }
      async function go() {
        if (busy) return; busy = true;
        chk.classList.add('busy');
        document.getElementById('lbl').innerHTML = '<b>Vérification…</b>';
        var t0 = Date.now(), n = await solve(), wait = Math.max(0, 1300 - (Date.now() - t0));
        setTimeout(function () {
          document.getElementById('nonce').value = n;
          chk.classList.remove('busy'); chk.classList.add('done');
          document.getElementById('lbl').innerHTML = '<b>Vérifié</b> — envoi en cours…';
          document.getElementById('f').submit();
        }, wait);
      }
      chk.addEventListener('click', go);
      chk.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    })();
    </script>
<?php elseif ($state === 'solved' || $state === 'done'): ?>
    <div class="panel-b">
      <div class="eyebrow" style="color:var(--ok)">C’est fait</div>
      <h1>Votre message est délivré.</h1>
      <p>Il arrive dans quelques secondes dans la boîte de <b><?= e($ch['mailbox']) ?></b>. Vos prochains messages lui parviendront directement, sans nouvelle confirmation.</p>
      <p class="note">Vous pouvez fermer cette page.</p>
    </div>
<?php elseif ($state === 'expired'): ?>
    <div class="panel-b">
      <div class="eyebrow">Lien expiré</div>
      <h1>Ce lien n’est plus valable.</h1>
      <p>Les confirmations sont valables <?= bmp_challenge_days() ?> jours. Renvoyez simplement votre message : une nouvelle demande vous sera adressée.</p>
    </div>
<?php else: ?>
    <div class="panel-b">
      <div class="eyebrow">Lien inconnu</div>
      <h1>Ce lien ne correspond à aucun message.</h1>
      <p>Vérifiez que l’adresse a été copiée en entier depuis l’e-mail reçu.</p>
    </div>
<?php endif; ?>
<?php if (($promo = bmp_promo_url()) !== ''): ?>
    <div class="promo-big">
      <div class="eyebrow">Belfroi Mail Protect</div>
      <h2>Vous aussi, protégez votre boîte mail.</h2>
      <p>Spam, hameçonnage, fausses factures, usurpations : ils s’arrêtent avant d’arriver chez vous.</p>
      <a class="btn" href="<?= e($promo) ?>">Découvrir Belfroi Mail Protect</a>
    </div>
<?php endif; ?>
  </div>
</main>
<?php bmp_foot();
