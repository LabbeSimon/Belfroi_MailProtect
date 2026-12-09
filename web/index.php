<?php
/**
 * Belfroi Mail Protect — page produit + demande d'accès.
 * Désactivée par défaut (landing_page = false) : l'accueil renvoie alors vers le tableau de bord.
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';
if (!bmp_cfg('landing_page', false)) {
    header('Location: /app');
    exit;
}
bmp_session();

$sent = false;
$error = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['form'] ?? '') === 'lead') {
    $email = trim((string) ($_POST['email'] ?? ''));
    $name = trim((string) ($_POST['name'] ?? ''));
    $company = trim((string) ($_POST['company'] ?? ''));
    $boxes = trim((string) ($_POST['boxes'] ?? ''));
    $message = trim((string) ($_POST['message'] ?? ''));
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $recent = (int) (bmp_one("SELECT COUNT(*) n FROM leads WHERE ip = ? AND ts > datetime('now','-1 hour')", [$ip])['n'] ?? 0);
    if (!bmp_check_csrf()) {
        $error = 'La page a expiré, merci de renvoyer le formulaire.';
    } elseif (($_POST['website'] ?? '') !== '' || $recent >= 3) {
        $sent = true; // robot ou abus : on ne dit rien
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || mb_strlen($name) < 2) {
        $error = 'Indiquez votre nom et une adresse e-mail valide.';
    } else {
        bmp_q('INSERT INTO leads(email, name, company, mailboxes, message, source, ip) VALUES (?,?,?,?,?,?,?)', [
            mb_substr($email, 0, 190), mb_substr($name, 0, 120), mb_substr($company, 0, 160),
            mb_substr($boxes, 0, 20), mb_substr($message, 0, 2000), mb_substr((string) ($_POST['ref'] ?? ''), 0, 40), $ip,
        ]);
        $body = "Nouvelle demande d'accès Belfroi Mail Protect\n\n"
            . "Nom : $name\nE-mail : $email\nEntreprise : $company\nBoîtes : $boxes\nOrigine : " . ($_POST['ref'] ?? '') . "\n\n$message\n";
        $to = (string) bmp_cfg('leads_to', '');
        $from = (string) bmp_cfg('from_address', '');
        if ($to !== '' && $from !== '') {
            @mail($to, '=?UTF-8?B?' . base64_encode("Belfroi Mail Protect : demande d'accès de $name") . '?=', $body,
                "From: Belfroi Mail Protect <$from>\r\nReply-To: $email\r\nContent-Type: text/plain; charset=UTF-8\r\n",
                '-f ' . $from);
        }
        $sent = true;
    }
}

$s = bmp_public_stats(30);
$ref = preg_replace('/[^a-z0-9_-]/i', '', (string) ($_GET['ref'] ?? ''));
bmp_head('Belfroi Mail Protect — votre boîte mail protégée du spam et de l’hameçonnage');
?>
<header class="top">
  <div class="wrap top-in">
    <?= bmp_logo() ?>
    <nav class="nav">
      <a class="hide-m" href="#fonctionnement">Fonctionnement</a>
      <a class="hide-m" href="#fonctionnalites">Fonctionnalités</a>
      <a class="hide-m" href="#acces">Tarifs</a>
      <a href="/app">Espace client</a>
      <a class="btn small" href="#acces">Demander l’accès</a>
    </nav>
  </div>
</header>

<?php if ($ref === 'defi'): ?>
<div style="background:var(--soft);border-bottom:1px solid var(--line)">
  <div class="wrap" style="padding:14px 24px;font-size:15px">
    Vous venez de confirmer un message pour une boîte protégée. <b>Votre boîte mail peut l’être aussi.</b>
  </div>
</div>
<?php endif; ?>

<section class="hero">
  <div class="wrap hero-grid">
    <div>
      <div class="eyebrow">Sécurité de la messagerie · Hébergé en France</div>
      <h1>Votre boîte mail ne reçoit plus que ce qui compte.</h1>
      <p class="lead">Belfroi Mail Protect arrête le spam, l’hameçonnage et les usurpations avant qu’ils n’arrivent. Vos contacts passent directement. Les inconnus confirment, une seule fois, qu’ils sont bien des personnes.</p>
      <div class="cta">
        <a class="btn" href="#acces">Demander l’accès</a>
        <a class="btn ghost" href="#fonctionnement">Voir comment ça marche</a>
      </div>
    </div>
    <?php if ((string) bmp_cfg('public_stats_mailbox', '') !== ''): ?>
    <aside class="live" aria-label="Statistiques de la boîte de démonstration">
      <div class="live-h"><span class="dot"></span> En direct · boîte de démonstration</div>
      <div class="live-row"><span>Messages analysés</span><b><?= number_format($s['analysed'], 0, ',', ' ') ?></b></div>
      <div class="live-row"><span>Messages retenus</span><b><?= number_format($s['held'], 0, ',', ' ') ?></b></div>
      <div class="live-row"><span>Usurpations détectées</span><b><?= number_format($s['spoof'], 0, ',', ' ') ?></b></div>
      <div class="live-row"><span>Expéditeurs vérifiés</span><b><?= number_format($s['verified'], 0, ',', ' ') ?></b></div>
      <div class="live-note">30 derniers jours, sur la boîte <?= e((string) bmp_cfg('public_stats_mailbox')) ?>, protégée par le service.</div>
    </aside>
    <?php endif; ?>
  </div>
</section>

<section class="block" id="fonctionnement">
  <div class="wrap">
    <div class="eyebrow">Fonctionnement</div>
    <h2>Trois étapes, à chaque message.</h2>
    <p class="intro">Le filtrage se fait sur le serveur, avant la livraison. Rien à installer sur vos ordinateurs ni vos téléphones.</p>
    <div class="steps">
      <div class="step"><div class="n">01</div><h3>Analyse</h3><p>Chaque message est contrôlé : authenticité de l’expéditeur (SPF, DKIM, DMARC), réputation de l’adresse IP et détection de l’hameçonnage.</p></div>
      <div class="step"><div class="n">02</div><h3>Tri</h3><p>Vos correspondants connus arrivent directement. Un inconnu est mis de côté et reçoit une demande de confirmation. Les usurpations sont retenues.</p></div>
      <div class="step"><div class="n">03</div><h3>Contrôle</h3><p>Chaque matin, un récapitulatif des messages retenus. Un clic pour délivrer un message ou bloquer un expéditeur, depuis le tableau de bord.</p></div>
    </div>
  </div>
</section>

<section class="block" id="fonctionnalites">
  <div class="wrap">
    <div class="eyebrow">Fonctionnalités</div>
    <h2>Ce qui protège votre boîte.</h2>
    <p class="intro">Pensé pour les petites entreprises, les indépendants et les associations qui n’ont pas d’équipe informatique.</p>
    <div class="feats">
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 4 6v6c0 5 3.4 9.3 8 10 4.6-.7 8-5 8-10V6z"/><path d="m9 12 2 2 4-4"/></svg></div><h3>Confirmation des inconnus</h3><p>Un expéditeur jamais vu confirme une fois qu’il est humain. Les robots, eux, ne le font jamais.</p></div>
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/><path d="m17 4 4 4"/></svg></div><h3>Anti-usurpation</h3><p>Un faux message « de votre banque » ou « de votre patron » qui échoue aux contrôles d’authenticité est retenu, même si l’adresse vous est familière.</p></div>
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16v12H5l-1 4z"/><path d="M8 9h8M8 12h5"/></svg></div><h3>Apprend vos contacts</h3><p>Toutes les personnes à qui vous écrivez sont reconnues automatiquement. Aucune liste à tenir.</p></div>
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="16"/><path d="M3 10h18"/></svg></div><h3>Aucune perte</h3><p>Rien n’est jamais supprimé. Les messages retenus restent dans un dossier « Quarantaine », visible depuis votre messagerie habituelle.</p></div>
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg></div><h3>Récapitulatif quotidien</h3><p>Un e-mail chaque matin avec la liste des messages retenus, s’il y en a. Sinon, silence.</p></div>
      <div class="feat"><div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 21h18M5 21V9l7-5 7 5v12"/><path d="M10 21v-6h4v6"/></svg></div><h3>Hébergé en France</h3><p>Vos messages ne quittent pas nos serveurs en France. Pas de sous-traitant américain, pas de publicité, pas de revente.</p></div>
    </div>
  </div>
</section>

<section class="block">
  <div class="wrap split">
    <div>
      <div class="eyebrow">Côté expéditeur</div>
      <h2>Ce que reçoit un inconnu qui vous écrit.</h2>
      <p class="intro" style="margin-bottom:22px">Un message court et clair, un bouton, et c’est réglé pour toujours. Vos clients et prospects ne sont pas bloqués : ils sont simplement vérifiés.</p>
      <ul class="list">
        <li>La demande part de votre propre adresse : votre correspondant sait tout de suite à qui il a écrit.</li>
        <li>Une seule confirmation par expéditeur, valable ensuite pour tous ses messages.</li>
        <li>Envoyée seulement aux expéditeurs authentifiés : jamais à une adresse usurpée.</li>
        <li>Jamais envoyée aux newsletters, notifications et robots : ils restent dans leur circuit habituel.</li>
      </ul>
    </div>
    <div class="mail" aria-label="Aperçu du message de confirmation">
      <div class="mail-h"><b>contact@votre-entreprise.fr</b> via Belfroi Mail Protect<br>Objet : <b>Votre message pour contact@votre-entreprise.fr attend une confirmation</b></div>
      <div class="mail-b">
        <p style="margin:0 0 12px">Bonjour,</p>
        <p style="margin:0 0 12px">Vous avez écrit à <b>contact@votre-entreprise.fr</b>. Cette boîte est protégée par Belfroi Mail Protect : pour que votre message soit délivré, confirmez simplement que vous êtes une personne.</p>
        <span class="btn">Délivrer mon message</span>
        <p class="note" style="margin:0">C’est à faire une seule fois.</p>
        <div class="promo"><b>Vous aussi, protégez votre boîte mail</b> contre le spam et l’hameçonnage. →</div>
      </div>
    </div>
  </div>
</section>

<section class="block" id="acces">
  <div class="wrap">
    <div class="eyebrow">Tarifs et accès</div>
    <h2>Lancement en cours : demandez votre accès.</h2>
    <p class="intro">Nous ouvrons le service à quelques entreprises pour commencer. Tarif par boîte et par mois, sans engagement, communiqué avec la proposition. Pour les boîtes hébergées sur nos serveurs dès aujourd’hui ; bientôt aussi en protection devant votre messagerie actuelle (Microsoft 365, Google Workspace, OVH, IONOS…).</p>
    <?php if ($sent): ?>
      <div class="flash">Merci, votre demande est bien arrivée. Nous vous répondons rapidement.</div>
    <?php else: ?>
      <?php if ($error): ?><div class="flash err"><?= e($error) ?></div><?php endif; ?>
      <form class="lead" method="post" action="/#acces">
        <input type="hidden" name="form" value="lead">
        <input type="hidden" name="csrf" value="<?= e(bmp_csrf()) ?>">
        <input type="hidden" name="ref" value="<?= e($ref) ?>">
        <div class="hp" aria-hidden="true"><label>Site web <input type="text" name="website" tabindex="-1" autocomplete="off"></label></div>
        <div><label for="f-name">Nom</label><input id="f-name" type="text" name="name" required maxlength="120" autocomplete="name"></div>
        <div><label for="f-email">E-mail professionnel</label><input id="f-email" type="email" name="email" required maxlength="190" autocomplete="email"></div>
        <div><label for="f-company">Entreprise</label><input id="f-company" type="text" name="company" maxlength="160" autocomplete="organization"></div>
        <div><label for="f-boxes">Nombre de boîtes à protéger</label><input id="f-boxes" type="number" name="boxes" min="1" max="10000" inputmode="numeric"></div>
        <div class="full"><label for="f-msg">Votre messagerie actuelle, vos besoins (facultatif)</label><textarea id="f-msg" name="message" rows="4" maxlength="2000"></textarea></div>
        <div class="full"><button class="btn" type="submit">Envoyer ma demande</button>
          <p class="note">Vos coordonnées servent uniquement à vous répondre. <a href="https://connect.rayor.fr/privacy">Politique de confidentialité</a>.</p></div>
      </form>
    <?php endif; ?>
  </div>
</section>

<?php bmp_foot();
