<?php
/**
 * Version mise en forme d'un message retenu, affichée dans une iframe sandbox du tableau de bord.
 *
 * Le HTML a déjà été reconstruit par bmp-preview à partir d'une liste blanche. En plus, cette réponse
 * porte une CSP « sandbox » (origine opaque, aucun script, aucun formulaire, même ouverte seule dans un
 * onglet) qui n'autorise que les images intégrées (data:) et les styles en ligne : aucune ressource
 * distante ne peut être chargée, aucun pixel espion ne peut prévenir l'expéditeur.
 */
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/lib-apercu.php';
bmp_session();

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, private');
header('X-Frame-Options: SAMEORIGIN');

$box = strtolower(trim((string) ($_GET['box'] ?? '')));
$row = bmp_held_message((int) ($_GET['m'] ?? 0), $box);
$data = $row ? bmp_preview_data($row) : null;
if (!$data || !is_string($data['html'] ?? null)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Aperçu indisponible.';
    exit;
}

header("Content-Security-Policy: sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
    . "font-src 'none'; media-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'");
header('Content-Type: text/html; charset=utf-8');
echo '<!doctype html><html lang="fr"><head><meta charset="utf-8">'
    . '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">'
    . '<style>' . bmp_frame_css() . '</style></head><body>' . $data['html'] . '</body></html>';
