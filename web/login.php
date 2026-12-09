<?php
/**
 * Connexion via Rayor Connect (obligatoire, pas de compte local).
 * client_id = domaine public de l'instance ; la redirection revient sur https://<public_host>/login,
 * puis l'API Connect échange le code contre l'e-mail du compte, comparé à « owners » de la configuration.
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';
bmp_session();

if (isset($_GET['code'])) {
    $ctx = stream_context_create(['http' => ['timeout' => 10, 'header' => "User-Agent: BelfroiMailProtect/1.0\r\n"]]);
    // client_id est transmis pour que Rayor Connect puisse vérifier que le code a bien été émis
    // pour cette instance ; si la réponse indique l'application destinataire, on la contrôle aussi.
    $body = @file_get_contents(CONNECT_URL . '/api.php?' . http_build_query(['code' => (string) $_GET['code'], 'client_id' => bmp_host()]), false, $ctx);
    $data = $body ? json_decode($body, true) : null;
    $aud = is_array($data) ? ($data['aud'] ?? $data['client_domain'] ?? $data['client_id'] ?? null) : null;
    if ($aud !== null && strtolower((string) $aud) !== strtolower(bmp_host())) {
        $data = null;
    }
    if (is_array($data) && !isset($data['error']) && !empty($data['email'])) {
        session_regenerate_id(true);
        $_SESSION['bmp_email'] = strtolower(trim((string) $data['email']));
        $dest = $_SESSION['after_login'] ?? '/app';
        unset($_SESSION['after_login']);
        if (!is_string($dest) || $dest === '' || $dest[0] !== '/' || str_starts_with($dest, '//')) {
            $dest = '/app';
        }
        header('Location: ' . $dest);
        exit;
    }
    http_response_code(502);
    bmp_head('Connexion impossible — Belfroi Mail Protect', '', false);
    echo '<header class="top"><div class="wrap top-in">' . bmp_logo() . '</div></header><main class="center"><div class="panel"><div class="panel-b">'
        . '<h1>Connexion impossible</h1><p>Le jeton Rayor Connect est invalide ou a expiré.</p><a class="btn" href="/login">Réessayer</a></div></div></main>';
    bmp_foot();
    exit;
}

$next = (string) ($_GET['next'] ?? '');
if ($next !== '' && $next[0] === '/' && !str_starts_with($next, '//')) {
    $_SESSION['after_login'] = $next;
}
header('Location: ' . CONNECT_URL . '/authorize.php?' . http_build_query([
    'client_id' => bmp_host(),
    'redirect_uri' => 'https://' . bmp_host() . '/login',
    'scope' => 'openid profile email',
    'response_type' => 'code',
]));
