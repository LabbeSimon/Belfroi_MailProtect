-- Belfroi Mail Protect : règles rspamd pour des boîtes francophones. À copier dans /etc/rspamd/rspamd.local.lua.
-- Un domaine étranger n est pas pénalisé en soi : seulement quand le texte est en FRANÇAIS mais envoyé depuis un
-- domaine d un pays non francophone (schéma typique des arnaques « Lidl/SilverCrest » depuis des domaines .de volés).
local etrangers = { de=true, at=true, pl=true, nl=true, cz=true, sk=true, hu=true, ro=true, bg=true, hr=true,
  si=true, ru=true, ua=true, by=true, kz=true, cn=true, jp=true, kr=true, tw=true, hk=true, vn=true, th=true,
  id=true, ["in"]=true, pk=true, br=true, ar=true, mx=true, cl=true, tr=true, ir=true, gr=true,
  pt=true, es=true, it=true, dk=true, se=true, no=true, fi=true, ee=true, lt=true, lv=true }
-- extensions bon marché très utilisées par le spam
local douteuses = { xyz=true, top=true, click=true, icu=true, sbs=true, cfd=true, bond=true, cyou=true,
  buzz=true, monster=true, quest=true, rest=true, lol=true, autos=true, beauty=true, hair=true, makeup=true }

local function tld_from(task)
  local from = task:get_from("mime")
  if not from or not from[1] or not from[1].domain then return nil end
  return (from[1].domain:match("%.([%a]+)$") or ""):lower()
end

rspamd_config.FR_DEPUIS_TLD_ETRANGER = {
  callback = function(task)
    local tld = tld_from(task)
    if not tld or not etrangers[tld] then return false end
    for _, p in ipairs(task:get_text_parts() or {}) do
      if p:get_language() == "fr" then return true, tld end
    end
    return false
  end,
  score = 4.5,
  description = "Texte en français envoyé depuis un domaine d un pays non francophone",
  group = "local",
}

rspamd_config.FROM_TLD_DOUTEUSE = {
  callback = function(task)
    local tld = tld_from(task)
    if tld and douteuses[tld] then return true, tld end
    return false
  end,
  score = 3.0,
  description = "Expéditeur sur une extension bon marché très utilisée par le spam",
  group = "local",
}

-- Nom affiché fait de mots collés par des tirets bas (« Offre_de_Remerciement », « Votre_avis_compte »)
-- ET domaine d un pays non francophone : signature de campagnes d arnaque observées fin 2026.
rspamd_config.NOM_SOULIGNE_ETRANGER = {
  callback = function(task)
    local from = task:get_from("mime")
    if not from or not from[1] or not from[1].name or not from[1].domain then return false end
    local name = from[1].name:gsub("^%s+", ""):gsub("%s+$", "")
    local tld = (from[1].domain:match("%.([%a]+)$") or ""):lower()
    if etrangers[tld] and name:find("_") and not name:find("%s") then return true, tld end
    return false
  end,
  score = 7.0,
  description = "Nom affiché en mots_collés_par_tirets_bas depuis un domaine d un pays non francophone",
  group = "local",
}
