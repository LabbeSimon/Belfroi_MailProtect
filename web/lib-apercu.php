<?php
/**
 * Belfroi Mail Protect — aperçu sûr des messages en quarantaine (côté site).
 *
 * Le site ne lit jamais les boîtes : il demande l'aperçu au service `bmp-preview` (table `previews`),
 * qui lit le fichier du message SANS toucher à ses drapeaux (ni libéré, ni marqué comme lu) et rend
 * un aperçu nettoyé : texte brut, HTML reconstruit depuis une liste blanche, liens désarmés et analysés,
 * pièces jointes décrites (jamais servies), en-têtes et authentification.
 *
 * Contrôle d'accès : un message n'est montré que s'il est retenu dans une boîte pilotée par le compte
 * connecté (bmp_user_boxes). L'identifiant seul ne suffit jamais.
 */
declare(strict_types=1);

const BMP_PREVIEW_STALE = 20;    // secondes sans réponse du service avant de le signaler

/** Message retenu d'une boîte pilotée par le compte connecté, avec l'état de son aperçu ; null sinon. */
function bmp_held_message(int $id, string $box): ?array
{
    if ($id <= 0 || !in_array($box, bmp_user_boxes(), true)) {
        return null;
    }
    return bmp_one("SELECT m.*, p.state AS p_state, p.data AS p_data, p.error AS p_error,
                           CAST(strftime('%s','now') - strftime('%s', p.requested_at) AS INTEGER) AS p_age
                    FROM messages m LEFT JOIN previews p ON p.msg_id = m.id
                    WHERE m.id = ? AND m.mailbox = ? AND m.status = 'quarantined'", [$id, $box]);
}

/** Demande l'aperçu complet au service (sans effet si une demande est déjà en cours). */
function bmp_request_preview(int $id, string $box): void
{
    bmp_q("INSERT INTO previews(msg_id, mailbox, state, requested_at) VALUES (?, ?, 'pending', datetime('now'))
           ON CONFLICT(msg_id) DO UPDATE SET state = 'pending', requested_at = datetime('now')
           WHERE previews.state <> 'pending'", [$id, $box]);
}

/** Faut-il (re)demander l'aperçu ? Jamais en boucle : un échec ne se relance que sur demande explicite. */
function bmp_preview_needed(array $row, bool $retry): bool
{
    $st = $row['p_state'] ?? null;
    if ($st === null || $st === 'snippet' || ($st === 'ready' && empty($row['p_data']))) {
        return true;
    }
    return $retry && in_array($st, ['missing', 'error', 'gone'], true);
}

function bmp_preview_data(array $row): ?array
{
    if (($row['p_state'] ?? '') !== 'ready' || empty($row['p_data'])) {
        return null;
    }
    $d = json_decode((string) $row['p_data'], true);
    return is_array($d) ? $d : null;
}

/** Domaine réel mis en évidence : sous-domaines discrets, domaine enregistrable surligné. */
function bmp_pv_domain(array $l): string
{
    $pre = (string) ($l['host_prefix'] ?? '');
    $dom = (string) ($l['domain'] ?? $l['host'] ?? '');
    $out = '<span class="pv-sub">' . e($pre) . '</span><b class="pv-dom">' . e($dom) . '</b>';
    if (!empty($l['host_unicode'])) {
        $out .= ' <span class="note">(s’affiche « ' . e((string) $l['host_unicode']) . ' »)</span>';
    }
    return $out;
}

/** Adresse avec son domaine en évidence. */
function bmp_pv_addr(string $addr): string
{
    $at = strrpos($addr, '@');
    if ($at === false) {
        return e($addr);
    }
    return e(substr($addr, 0, $at + 1)) . '<b class="pv-dom">' . e(substr($addr, $at + 1)) . '</b>';
}

function bmp_pv_size(int $n): string
{
    if ($n < 1024) {
        return $n . ' o';
    }
    if ($n < 1024 * 1024) {
        return round($n / 1024) . ' Ko';
    }
    return number_format($n / 1048576, 1, ',', ' ') . ' Mo';
}

/** Pastille d'un résultat d'authentification. */
function bmp_pv_auth(string $label, string $v): string
{
    [$txt, $cls] = [
        'pass' => ['réussi', 'ok'], 'fail' => ['échec', 'red'], 'softfail' => ['échec léger', 'warn'],
        'neutral' => ['neutre', ''], 'none' => ['absent', ''], 'error' => ['erreur', 'warn'], 'unknown' => ['non vérifié', ''],
    ][$v] ?? [$v, ''];
    return '<span class="pill ' . $cls . '">' . e($label) . ' ' . e($txt) . '</span>';
}

/** Explication du motif de quarantaine Belfroi. */
function bmp_pv_reason(string $reason): string
{
    return [
        'unknown' => 'Expéditeur inconnu : il n’a encore jamais échangé avec cette boîte.',
        'spoof' => 'Usurpation : le domaine de l’expéditeur ne reconnaît pas ce message (DMARC en échec).',
        'blocked' => 'Expéditeur ou domaine que vous avez bloqué.',
        'spam' => 'Spam détecté par le filtre (rspamd).',
        'automated' => 'Envoi automatique d’un expéditeur inconnu (newsletter, publicité, appel aux dons…).',
    ][$reason] ?? 'Retenu par Belfroi Mail Protect.';
}

/** Feuille de style de l'iframe : celle du mail est déjà filtrée, celle-ci ajoute les repères de sécurité. */
function bmp_frame_css(): string
{
    return <<<CSS
html{background:#fff;color:#111}
body{margin:0;padding:14px;font:15px/1.5 -apple-system,"Helvetica Neue",Helvetica,Arial,sans-serif;overflow-wrap:anywhere}
img{max-width:100%;height:auto}table{max-width:100%}
.bmp-img{display:inline-block;padding:2px 6px;border:1px dashed #b5b9c4;color:#5d6270;font-size:12px;background:#f4f5f8}
a.bmpl{color:#0b3bb0;text-decoration:underline dotted;cursor:help;position:relative;outline:none}
a.bmpl:focus{background:#fff3c4}
a.bmpl:hover::after,a.bmpl:focus::after{content:"Lien [" attr(data-n) "] \\2192  " attr(data-h) "\\A" attr(title);white-space:pre-wrap;position:absolute;left:0;top:100%;z-index:9;margin-top:4px;width:max-content;min-width:200px;max-width:min(86vw,520px);padding:8px 10px;background:#0d0f14;color:#fff;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;word-break:break-all;text-decoration:none;text-align:left;font-weight:400}
a.bmpx{color:#8e0004;text-decoration:line-through;cursor:not-allowed}
sup.bmpn{font:700 10px/1 sans-serif;color:#4a4f5c;margin-left:2px}sup.bmpn.bad{color:#8e0004}
CSS;
}

/** Styles de la liste de quarantaine et du panneau d'aperçu (mobile d'abord). */
function bmp_preview_css(): string
{
    return <<<CSS
.ql{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}
.qi{display:flex;flex-direction:column;gap:10px;padding:14px 0;border-bottom:1px solid var(--line)}
.qi.on{background:var(--soft)}
.qi-main{display:grid;gap:2px;color:var(--ink);text-decoration:none;min-width:0;-webkit-tap-highlight-color:transparent}
.qi-main:hover .qi-subj,.qi-main:focus-visible .qi-subj{color:var(--blue)}
.qi-top{display:flex;justify-content:space-between;gap:10px;align-items:baseline;min-width:0}
.qi-who{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.qi-when{flex:0 0 auto;font-size:12px;color:var(--faint)}
.qi-addr{font-size:13px;color:var(--faint);overflow-wrap:anywhere}
.qi-subj{font-weight:600;font-size:15px;margin-top:4px;overflow-wrap:anywhere}
.qi-snip{color:var(--sub);font-size:14px;line-height:1.45;display:-webkit-box;-webkit-line-clamp:2;line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere}
.qi-tags{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px}
.qi-acts{justify-content:flex-start}
@media (min-width:900px){.qi{flex-direction:row;align-items:flex-start;gap:18px;padding:14px 10px}.qi-main{flex:1}.qi-acts{justify-content:flex-end;flex:0 0 auto;max-width:300px}}
body.pv-open{overflow:hidden}
.pv-veil{position:fixed;inset:0;background:rgba(8,10,16,.45);z-index:40}
.pv{position:fixed;inset:0;z-index:41;background:var(--bg);display:flex;flex-direction:column}
@media (min-width:900px){.pv{left:auto;width:min(760px,100%);border-left:1px solid var(--line);box-shadow:-24px 0 60px rgba(0,0,0,.18)}}
.pv-bar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 16px;border-bottom:1px solid var(--line);flex:0 0 auto}
.pv-x{text-decoration:none;font-weight:600;font-size:14px;padding:10px 0;color:var(--ink)}
.pv-b{flex:1;overflow-y:auto;-webkit-overflow-scrolling:touch;overscroll-behavior:contain;padding:18px 16px 28px}
.pv-acts{flex:0 0 auto;display:flex;gap:8px;padding:10px 16px calc(10px + env(safe-area-inset-bottom));border-top:1px solid var(--line);background:var(--bg)}
.pv-acts form{flex:1;margin:0}.pv-acts .btn{width:100%;justify-content:center;padding:12px 8px}
.pv h2{font-size:21px;margin:0 0 10px;overflow-wrap:anywhere;line-height:1.25}
.pv-from{font-size:15px;overflow-wrap:anywhere}.pv-from .addr{color:var(--sub)}
.pv-dom{color:var(--ink);background:color-mix(in srgb,var(--warn) 22%,transparent);padding:0 3px;font-weight:700}
.pv-sub{color:var(--faint)}
.pv-auth{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 0}
.pv-warn{list-style:none;margin:16px 0 0;padding:0;display:grid;gap:6px}
.pv-warn li{padding:9px 12px;border-left:3px solid var(--line);background:var(--soft);font-size:14px}
.pv-warn li.danger{border-left-color:var(--red)}.pv-warn li.warn{border-left-color:var(--warn)}.pv-warn li.info{border-left-color:var(--blue)}
.pv-sec{margin:24px 0 0}.pv-sec h3{font-size:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:var(--faint);margin:0 0 10px}
.pv-kv{display:grid;grid-template-columns:minmax(90px,max-content) 1fr;gap:6px 14px;font-size:14px;margin:0}
.pv-kv dt{color:var(--faint)}.pv-kv dd{margin:0;overflow-wrap:anywhere;min-width:0}
.pv-switch{display:inline-flex;margin:22px 0 10px;border:1px solid var(--line);max-width:100%}
.pv-switch a{padding:10px 14px;font-size:14px;text-decoration:none;color:var(--sub)}.pv-switch a.on{background:var(--ink);color:var(--bg)}
.pv-text{white-space:pre-wrap;overflow-wrap:anywhere;font:15px/1.55 "Helvetica Neue",Helvetica,Inter,Arial,sans-serif;margin:0;padding:16px;background:var(--soft);border:1px solid var(--line)}
.pv-frame{display:block;width:100%;height:68vh;min-height:380px;border:1px solid var(--line);background:#fff}
.pv-wait{padding:26px 16px;border:1px dashed var(--line);color:var(--sub);text-align:center;margin-top:22px}
.pv-links{margin:0;padding:0 0 0 26px;display:grid;gap:14px;font-size:14px}
.pv-links li.bad::marker{color:var(--red);font-weight:700}
.pv-links .lt{font-weight:600;overflow-wrap:anywhere}
.pv-url{display:block;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace;color:var(--sub);word-break:break-all;margin:3px 0 6px}
.pv-lw{color:var(--red);font-size:13px;margin:2px 0}
.pv-att{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}
.pv-att li{padding:10px 0;border-bottom:1px solid var(--line);font-size:14px;overflow-wrap:anywhere}
.pv-att li.danger>b{color:var(--red)}
.pv-att .al{display:block;font-size:13px;margin-top:3px;color:var(--sub)}.pv-att .al.danger{color:var(--red)}.pv-att .al.warn{color:var(--warn)}
.pv-syms{margin:6px 0 0;padding:0 0 0 18px;font-size:13px;color:var(--sub)}
details.pv-tech{margin-top:10px}details.pv-tech summary{cursor:pointer;font-size:14px;color:var(--sub);padding:8px 0}
@media (min-width:900px){.pv-b{padding:22px 26px 30px}.pv-bar,.pv-acts{padding-left:26px;padding-right:26px}.pv-acts form{flex:0 0 auto}}
CSS;
}
