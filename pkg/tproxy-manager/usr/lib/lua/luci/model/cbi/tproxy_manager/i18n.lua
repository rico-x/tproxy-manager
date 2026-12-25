local i18n = require "luci.i18n"
local parser = require "luci.template.parser"

-- The catalog is not in /usr/lib/lua/luci/i18n on purpose. LuCI sends everything
-- found there to the browser with every page of the interface, and these texts are
-- only used here, on the router. The name keeps it apart from LuCI's own catalog;
-- LuCI cuts such names at five characters.
local DIR = os.getenv("TPM_I18N_DIR") or "/usr/share/tproxy-manager/i18n"
local lang = i18n.context and i18n.context.lang
local OWN = "tpm"
local loaded = lang and parser.load_catalog(OWN, DIR .. "/" .. lang)

return function(key)
  local text
  if loaded and parser.change_catalog(OWN) then
    text = parser.translate(key)
    parser.change_catalog(lang)
  end
  return text or i18n.translate(key)
end
