//! Texts and HTML of the challenge and digest mails (identical to the Python service).

use crate::py::{head, html_escape as esc, strip};

pub struct Challenge {
    pub id: i64,
    pub token: Option<String>,
    pub mailbox: Option<String>,
    pub sender: Option<String>,
    pub sender_name: Option<String>,
    pub subject: Option<String>,
    pub msgid: Option<String>,
}

pub struct Quarantined {
    pub sender: Option<String>,
    pub sender_name: Option<String>,
    pub subject: Option<String>,
    pub reason: Option<String>,
}

/// `str(x)` of an optional column inside an f-string.
fn s(x: &Option<String>) -> &str {
    x.as_deref().unwrap_or("None")
}

/// `x or ""`.
fn or_empty(x: &Option<String>) -> &str {
    x.as_deref().unwrap_or("")
}

pub fn layout(title: &str, inner: &str) -> String {
    format!(
        r##"<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title}</title></head>
<body style="margin:0;background:#f3f4f7;font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#111">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:28px 12px">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#fff;border:1px solid #e3e5ea">
<tr><td style="padding:22px 28px;border-bottom:3px solid #07297E;font-weight:700;font-size:15px;letter-spacing:.02em">
<span style="color:#07297E">BELFROI</span> MAIL PROTECT</td></tr>
<tr><td style="padding:26px 28px 8px;font-size:15px;line-height:1.6">{inner}</td></tr>
</table></td></tr></table></body></html>"##,
        title = esc(title),
    )
}

/// Subject, text and HTML of a challenge. `None` when the challenge has no mailbox
/// (the Python code fails on it and marks the challenge as an error).
pub fn challenge_mail(ch: &Challenge, site: &str, promo: &str, days: i64) -> Option<(String, String, String)> {
    let mailbox = ch.mailbox.as_deref()?;
    let name = strip(or_empty(&ch.sender_name));
    let hello = if name.is_empty() { "Bonjour,".to_string() } else { format!("Bonjour {name},") };
    let subj = strip(or_empty(&ch.subject));
    let about = if subj.is_empty() { String::new() } else { format!(" (« {} »)", head(subj, 120)) };
    let url = format!("{site}/c/{}", s(&ch.token));
    let mut text = format!(
        "{hello}\n\nVous avez écrit à {mailbox}{about}.\n\
         Cette boîte est protégée par Belfroi Mail Protect. Pour que votre message soit délivré, \
         confirmez simplement que vous êtes une personne :\n\n\
         {url}\n\nC'est à faire une seule fois : vos prochains messages arriveront directement.\n\
         Ce lien est valable {days} jours.\n"
    );
    if !promo.is_empty() {
        text.push_str(&format!(
            "\n—\nVous aussi, protégez votre boîte mail contre le spam et l'hameçonnage :\n{promo}\n"
        ));
    }
    let mut inner = format!(
        r#"<p style="margin:0 0 14px">{hello}</p>
<p style="margin:0 0 14px">Vous avez écrit à <strong>{mailbox}</strong>{about}.</p>
<p style="margin:0 0 22px">Cette boîte est protégée par Belfroi Mail Protect. Pour que votre message soit délivré,
confirmez simplement que vous êtes une personne.</p>
<p style="margin:0 0 24px"><a href="{url}" style="display:inline-block;background:#07297E;color:#fff;
text-decoration:none;font-weight:700;padding:13px 22px">Délivrer mon message</a></p>
<p style="margin:0 0 6px;color:#555;font-size:13px">C'est à faire une seule fois : vos prochains messages arriveront directement.
Ce lien est valable {days} jours.</p>"#,
        hello = esc(&hello),
        mailbox = esc(mailbox),
        about = esc(&about),
        url = esc(&url),
    );
    if !promo.is_empty() {
        inner.push_str(&format!(
            r#"
<p style="margin:26px 0 22px;padding:14px 16px;background:#f3f5fb;border-left:3px solid #8e0004;font-size:14px">
<strong>Vous aussi, protégez votre boîte mail</strong> contre le spam et l'hameçonnage.<br>
<a href="{}" style="color:#07297E;font-weight:700">Découvrir Belfroi Mail Protect →</a></p>"#,
            esc(promo)
        ));
    }
    Some((
        format!("Votre message pour {mailbox} attend une confirmation"),
        text,
        layout("Confirmez votre message", &inner),
    ))
}

fn reason_label(reason: &str) -> &str {
    match reason {
        "unknown" => "inconnu",
        "spoof" => "usurpation",
        "blocked" => "bloqué",
        "spam" => "spam",
        other => other,
    }
}

/// Subject, text and HTML of the daily digest. `None` where Python's `html.escape` would fail
/// on a missing value.
pub fn digest_mail(
    mailbox: &str,
    rows: &[Quarantined],
    total: i64,
    nspam: i64,
    site: &str,
) -> Option<(String, String, String)> {
    let n = rows.len();
    let lines: Vec<String> = rows
        .iter()
        .map(|r| {
            let subject = r.subject.as_deref().filter(|x| !x.is_empty()).unwrap_or("(sans objet)");
            format!("- {} — {subject}", s(&r.sender))
        })
        .collect();
    let text = format!(
        "{n} message(s) retenu(s) en quarantaine ces dernières 24 h sur {total} reçu(s).\n\n\
         {}\n\n{nspam} spam(s) bloqué(s) en plus (visibles dans le tableau de bord).\n\
         Les délivrer ou bloquer leur expéditeur : {site}/app\n",
        lines.join("\n")
    );
    let mut items = String::new();
    for r in rows {
        let who = r.sender_name.as_deref().filter(|x| !x.is_empty()).or(r.sender.as_deref())?;
        let subject = r.subject.as_deref().filter(|x| !x.is_empty()).unwrap_or("(sans objet)");
        let reason = reason_label(r.reason.as_deref()?);
        items.push_str(&format!(
            "<tr><td style='padding:9px 0;border-bottom:1px solid #eee;font-size:14px'><strong>{}</strong>\
             <br><span style='color:#666'>{}</span></td>\
             <td style='padding:9px 0;border-bottom:1px solid #eee;font-size:12px;color:#888;text-align:right;white-space:nowrap'>\
             {}</td></tr>",
            esc(who),
            esc(subject),
            esc(reason)
        ));
    }
    let spam = if nspam != 0 { format!(", plus {nspam} spam(s) bloqué(s)") } else { String::new() };
    let inner = format!(
        "<p style='margin:0 0 6px;font-size:22px;font-weight:700'>{n} message(s) retenu(s)</p>\
         <p style='margin:0 0 18px;color:#555'>sur {total} reçu(s) ces dernières 24 h pour {}{spam}.</p>\
         <table width='100%' cellpadding='0' cellspacing='0'>{items}</table>\
         <p style='margin:22px 0'><a href='{site}/app' style='display:inline-block;background:#07297E;color:#fff;\
         text-decoration:none;font-weight:700;padding:12px 20px'>Ouvrir le tableau de bord</a></p>",
        esc(mailbox)
    );
    Some((
        format!("Belfroi Mail Protect : {n} message(s) en quarantaine"),
        text,
        layout("Récapitulatif", &inner),
    ))
}
