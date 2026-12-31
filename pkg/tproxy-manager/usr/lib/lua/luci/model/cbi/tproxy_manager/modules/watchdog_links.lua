-- The proxy link list of the Watchdog tab: what is known about the links, which of
-- them are shown and how. The page and the handler behind its pager use the same
-- three steps:
--   collect()  reads the files once and gives plain data
--   view()     filters and sorts the whole list and cuts one page out of it
--   html()     prints that page
-- A link is known by its hash; the number of a row is never sent back by the page.

local http = require "luci.http"
local xml = require "luci.xml"
local jsonc = require "luci.jsonc"
local fs = require "nixio.fs"
local sys = require "luci.sys"
local helpers = require "luci.model.cbi.tproxy_manager.modules.watchdog_helpers"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local proxy_links = require "tproxy_manager.proxy_links"
local share = require "tproxy_manager.subscription_share"
local xray_outbound = require "tproxy_manager.xray_outbound"
local active_link = require "tproxy_manager.active_link"
local dpi_view = require "tproxy_manager.dpi_view"
local dpi_strategies = require "tproxy_manager.dpi_strategies"
local quality_view = require "tproxy_manager.watchdog_quality_view"
local _ = require "luci.model.cbi.tproxy_manager.i18n"

local pcdata, trim, read_file = xml.pcdata, utils.trim, utils.read_file

local M = {}

M.SIZES = { 25, 50, 100 }
M.DEFAULT_SIZE = 50
-- The order and the page size are kept by the browser between visits.
M.COOKIE = "tpm_wd_view"

local function urldecode_component(s)
  s = tostring(s or ""):gsub("+", " ")
  return (s:gsub("%%(%x%x)", function(hex)
    return string.char(tonumber(hex, 16))
  end))
end

local function parse_query(query)
  local out = {}
  for pair in (query or ""):gmatch("([^&]+)") do
    local k, v = pair:match("^([^=]+)=(.*)$")
    if k then
      out[urldecode_component(k)] = urldecode_component(v)
    else
      out[urldecode_component(pair)] = ""
    end
  end
  return out
end

local function default_subscription_db()
  return {
    version = 1,
    next_id = 1,
    subscriptions = {},
    links = {},
    excluded = {},
    removed = {},
  }
end

local function normalize_subscription_db(db)
  if type(db) ~= "table" then db = default_subscription_db() end
  db.version = tonumber(db.version) or 1
  db.next_id = tonumber(db.next_id) or 1
  if type(db.subscriptions) ~= "table" then db.subscriptions = {} end
  if type(db.links) ~= "table" then db.links = {} end
  if type(db.excluded) ~= "table" then db.excluded = {} end
  if type(db.removed) ~= "table" then db.removed = {} end
  return db
end

local function read_subscription_db(path)
  local raw = read_file(path)
  if raw == "" then return default_subscription_db() end
  local ok, parsed = pcall(jsonc.parse, raw)
  if not ok or type(parsed) ~= "table" then return default_subscription_db() end
  return normalize_subscription_db(parsed)
end

local function subscription_source_entries_for_hash(db, hash)
  local item = db.links and db.links[hash]
  local entries = {}
  if type(item) == "table" and type(item.sources) == "table" then
    for skey, source in pairs(item.sources) do
      local typ = tostring(source.type or "happ")
      local id = tostring(source.id or "")
      entries[#entries + 1] = {
        key = skey,
        label = trim((source.label and tostring(source.label) ~= "" and source.label) or (typ .. " " .. id)),
        excluded = db.excluded and db.excluded[skey .. "|" .. hash] ~= nil
      }
    end
  end
  table.sort(entries, function(a, b) return tostring(a.label) < tostring(b.label) end)
  return entries
end

local function subscription_sources_for_hash(db, hash)
  local entries = subscription_source_entries_for_hash(db, hash)
  local labels = {}
  for __, source in ipairs(entries) do
    labels[#labels + 1] = source.label
  end
  table.sort(labels)
  return labels
end

local function is_subscription_link_excluded(db, hash)
  local entries = subscription_source_entries_for_hash(db, hash)
  if #entries == 0 then return false end
  for __, source in ipairs(entries) do
    if not source.excluded then return false end
  end
  return true
end

-- A line that a subscription has added belongs to it: the next update would undo an edit.
-- A copy of such a link that the user has added is local.
local function source_badges(db, entry)
  local entries = (entry.managed or entry.excluded) and subscription_source_entries_for_hash(db, entry.hash) or {}
  if #entries == 0 then return "<span class='svc-badge'>" .. pcdata(_("local")) .. "</span>" end
  local out = {}
  for __, source in ipairs(entries) do
    local class = source.excluded and "svc-badge" or "svc-badge ok"
    out[#out + 1] = "<span class='" .. class .. "'>" .. pcdata(source.label) .. "</span>"
  end
  if entry.excluded then
    out[#out + 1] = "<span class='svc-badge'>" .. _("Excluded") .. "</span>"
  end
  return table.concat(out, " ")
end

local function active_source_text(db, entry)
  if not entry then return "-" end
  local labels = (entry.managed or entry.excluded) and subscription_sources_for_hash(db, entry.hash) or {}
  local source = #labels > 0 and table.concat(labels, ", ") or _("local")
  local comment = trim(entry.comment or "")
  local hash = tostring(entry.hash or "")
  local short_hash = hash ~= "" and hash:sub(1, 8) or "-"
  if comment ~= "" then
    return string.format("%s · %s · %s", source, comment, short_hash)
  end
  return string.format("%s · %s", source, short_hash)
end

local function vless_signature(raw_link)
  raw_link = trim(raw_link)
  local scheme = proxy_links.scheme(raw_link)
  if scheme == "hysteria2" or scheme == "hy2" then
    local without_fragment = raw_link:gsub("#.*$", "")
    local base, query = without_fragment, ""
    if without_fragment:find("?", 1, true) then
      base = without_fragment:match("^(.-)%?") or without_fragment
      query = without_fragment:match("%?(.*)$") or ""
    end
    local _, body = base:match("^([A-Za-z][A-Za-z0-9+.-]*)://(.+)$")
    local authority = (body or ""):gsub("/.*$", "")
    local userinfo, hostport = authority:match("^(.-)@(.+)$")
    if not hostport then
      userinfo = ""
      hostport = authority
    end
    local address, port
    if hostport:match("^%[") then
      address, port = hostport:match("^%[([^%]]+)%]:(%d+)")
      if not address then
        address = hostport:match("^%[([^%]]+)%]$")
        port = "443"
      end
    else
      address, port = hostport:match("^([^:]+):(%d+)")
      if not address then
        address = hostport
        port = "443"
      end
    end
    local params = parse_query(query)
    return {
      protocol = "hy2",
      auth = trim(urldecode_component(userinfo or "")),
      address = trim(address or ""),
      port = tostring(port or "443"),
      server_name = trim(params.sni or "")
    }
  end
  local without_fragment = raw_link:gsub("#.*$", "")
  local base, query = without_fragment, ""
  if without_fragment:find("?", 1, true) then
    base = without_fragment:match("^(.-)%?") or without_fragment
    query = without_fragment:match("%?(.*)$") or ""
  end
  local auth = base:match("^vless://(.+)$")
  if not auth then return nil end
  local uuid, hostport = auth:match("^(.-)@(.+)$")
  if not uuid or not hostport then return nil end
  local address, port
  if hostport:match("^%[") then
    address, port = hostport:match("^%[([^%]]+)%]:(%d+)$")
  else
    address, port = hostport:match("^([^:]+):(%d+)$")
  end
  if not address or not port then return nil end
  local params = parse_query(query)
  return {
    protocol = "vless",
    uuid = trim(uuid),
    address = trim(address),
    port = tostring(port),
    public_key = trim(params.pbk ~= "" and params.pbk or params.publicKey or ""),
    short_id = trim(params.sid ~= "" and params.sid or params.shortId or ""),
    server_name = trim(params.sni ~= "" and params.sni or params.serverName or params.host or ""),
    network = params.type, security = params.security
  }
end

local function config_contains_signature(config_text, sig)
  if not sig or config_text == "" then return false end
  if sig.address == "" or sig.port == "" then return false end
  if not config_text:find(sig.address, 1, true) then return false end
  if not config_text:find(sig.port, 1, true) then return false end
  if sig.protocol == "hy2" then
    if sig.auth ~= "" and not config_text:find(sig.auth, 1, true) then return false end
    if sig.server_name ~= "" and not config_text:find(sig.server_name, 1, true) then return false end
    return true
  end
  if sig.uuid == "" or not config_text:find(sig.uuid, 1, true) then return false end
  local strong = 0
  if sig.public_key ~= "" and config_text:find(sig.public_key, 1, true) then strong = strong + 1 end
  if sig.short_id ~= "" and config_text:find(sig.short_id, 1, true) then strong = strong + 1 end
  if sig.server_name ~= "" and config_text:find(sig.server_name, 1, true) then strong = strong + 1 end
  return strong > 0 or (sig.public_key == "" and sig.short_id == "" and sig.server_name == "")
end

local function first_proxy_outbound(config_text)
  local ok, parsed = pcall(jsonc.parse, config_text)
  if not ok or type(parsed) ~= "table" then return nil end
  local outbounds = parsed.outbounds
  if type(outbounds) ~= "table" then return nil end
  for __, outbound in ipairs(outbounds) do
    if type(outbound) == "table" and tostring(outbound.tag or "") == "proxy" then
      return outbound
    end
  end
  return type(outbounds[1]) == "table" and outbounds[1] or nil
end

-- Transport and security under one name.
local function way_of(network, security)
  network, security = trim(network or ""):lower(), trim(security or ""):lower()
  if network == "" or network == "raw" then network = "tcp" end
  if network == "splithttp" then network = "xhttp" end
  if network == "websocket" then network = "ws" end
  return network .. " " .. (security ~= "" and security or "none")
end

local function outbound_value_signature(outbound)
  if type(outbound) ~= "table" then return nil end
  local protocol = trim(outbound.protocol or "")
  local settings = type(outbound.settings) == "table" and outbound.settings or {}
  local stream = type(outbound.streamSettings) == "table" and outbound.streamSettings or {}

  if protocol == "hysteria" then
    local hysteria = type(stream.hysteriaSettings) == "table" and stream.hysteriaSettings or {}
    local tls = type(stream.tlsSettings) == "table" and stream.tlsSettings or {}
    return {
      protocol = "hy2",
      address = trim(settings.address or ""),
      port = tostring(settings.port or ""),
      auth = trim(hysteria.auth or settings.auth or ""),
      server_name = trim(tls.serverName or "")
    }
  end

  if protocol == "vless" then
    local server = xray_outbound.endpoint(settings)
    if not server then return nil end
    local reality = type(stream.realitySettings) == "table" and stream.realitySettings or {}
    local tls = type(stream.tlsSettings) == "table" and stream.tlsSettings or {}
    return {
      protocol = "vless",
      address = trim(server.address or ""),
      port = tostring(server.port or ""),
      uuid = trim(server.id or ""),
      public_key = trim(reality.publicKey or ""),
      short_id = trim(reality.shortId or ""),
      server_name = trim(reality.serverName or tls.serverName or ""),
      way = way_of(stream.network, stream.security)
    }
  end

  return nil
end

local function signatures_match(active, candidate)
  if not active or not candidate then return false end
  if active.protocol ~= candidate.protocol then return false end
  if active.address == "" or candidate.address == "" or active.address ~= candidate.address then return false end
  if active.port == "" or candidate.port == "" or active.port ~= candidate.port then return false end

  if active.protocol == "hy2" then
    if active.auth ~= "" and candidate.auth ~= "" and active.auth ~= candidate.auth then return false end
    if active.server_name ~= "" and candidate.server_name ~= "" and active.server_name ~= candidate.server_name then return false end
    return true
  end

  if active.uuid == "" or candidate.uuid == "" or active.uuid ~= candidate.uuid then return false end
  if active.way ~= way_of(candidate.network, candidate.security) then return false end
  if active.public_key ~= "" and candidate.public_key ~= "" and active.public_key ~= candidate.public_key then return false end
  if active.short_id ~= "" and candidate.short_id ~= "" and active.short_id ~= candidate.short_id then return false end
  if active.server_name ~= "" and candidate.server_name ~= "" and active.server_name ~= candidate.server_name then return false end
  return true
end

local function find_active_entry(links, status, links_file, template_file)
  local applied_hash = trim(status.LAST_APPLIED_HASH or "")
  local outbound_file = trim(status.OUTBOUND_FILE or "")
  if outbound_file ~= "" then
    local config_text = read_file(outbound_file)
    -- sing-box holds the whole list there and names the link in use.
    local selected = config_text:match('"default"%s*:%s*"tpm%-(%x+)"')
    if selected then
      for __, entry in ipairs(links or {}) do
        if entry.hash == selected then return entry, "config" end
      end
    elseif config_text ~= "" then
      local outbound = first_proxy_outbound(config_text)
      local active_sig = outbound_value_signature(outbound)
      local protocol = outbound and outbound.protocol
      if protocol == "vless" or protocol == "trojan" then
        -- The same answer the strategies go by: the whole connection is compared.
        local exact = active_link.find(outbound_file, { links_file, template_file })
        for __, entry in ipairs(links or {}) do
          if entry.hash == exact then return entry, "config" end
        end
      end
      -- A configuration edited by hand, or another engine: what can be read from it.
      local found, known = {}, {}
      for __, entry in ipairs(links or {}) do
        local raw_link = entry.raw_link or entry.link or ""
        -- Taking a link apart is slow, and most links lead to another server: the start
        -- of the address is compared first, as it is written in the link.
        local start = raw_link:match("@%[?([^%]:/?#]*)") or ""
        local near
        if active_sig then near = active_sig.address ~= "" and raw_link:find(active_sig.address, 1, true)
        else near = config_text:find(start, 1, true) end
        local sig = near and vless_signature(raw_link) or nil
        local fits
        if active_sig then fits = signatures_match(active_sig, sig) else fits = config_contains_signature(config_text, sig) end
        -- An excluded link and a copy of it that the user has added are the same server.
        if fits and not known[entry.hash] then found[#found + 1], known[entry.hash] = entry, true end
      end
      for __, entry in ipairs(found) do
        if entry.hash == applied_hash then return entry, "state" end
      end
      if #found == 1 then return found[1], "config" end
      -- Several, and no word on which: better none than a wrong one.
      if #found > 1 or active_sig then return nil, "" end
    end
  end

  if applied_hash ~= "" then
    for __, entry in ipairs(links or {}) do
      if entry.hash == applied_hash then
        return entry, "state"
      end
    end
  end
  return nil, ""
end

-- The database keeps every link under its hash: no process is needed to find it.
-- An excluded link is shown even when the user has a copy of it in the list: it is the
-- only place to bring it back.
local function merge_excluded_subscription_links(entries, db)
  local extra = {}
  for hash, item in pairs(db.links or {}) do
    if is_subscription_link_excluded(db, hash) and type(item) == "table" and trim(item.raw_link or "") ~= "" then
      proxy_links.learn_hash(item.raw_link, hash)
      local parsed = helpers.parse_link_line(item.raw_link)
      if parsed then
        local state = utils.parse_kv_text(read_file("/tmp/tproxy-manager-watchdog-links/" .. hash .. ".state"))
        local labels = subscription_sources_for_hash(db, hash)
        extra[#extra + 1] = {
          index = #entries + #extra + 1,
          hash = hash,
          raw_link = parsed.raw_link,
          link = parsed.display_link,
          comment = parsed.comment,
          protocol_label = parsed.protocol_label,
          copy = 1,
          state = state,
          excluded = true,
          managed = true,
          sort_key = table.concat(labels, ",") .. "|" .. (parsed.comment or "") .. "|" .. hash
        }
      end
    end
  end
  table.sort(extra, function(a, b) return tostring(a.sort_key) < tostring(b.sort_key) end)
  for __, entry in ipairs(extra) do
    entry.sort_key = nil
    entries[#entries + 1] = entry
  end
  return entries
end

M.read_subscription_db = read_subscription_db
M.normalize_subscription_db = normalize_subscription_db
M.sources = subscription_sources_for_hash

-- get(option, default) reads the settings.
function M.collect(get)
  local d = { links_path = get("watchdog_links_file", "/etc/tproxy-manager/watchdog.links") }
  local rc, out = helpers.run_watchdog_command({ "status" })
  d.status = rc == 0 and helpers.parse_kv_text(out) or {}
  d.db = read_subscription_db(get("watchdog_subscriptions_file", "/etc/tproxy-manager/watchdog-subscriptions.json"))
  d.links, d.rev = helpers.parse_links_file(d.links_path, d.db)
  for i, entry in ipairs(d.links) do entry.file_index = i end
  d.file_count = #d.links
  -- What may be shared: the entries of the file, each link once.
  d.shareable = {}
  for __, entry in ipairs(d.links) do
    if entry.copy == 1 then d.shareable[#d.shareable + 1] = entry end
  end
  d.links = merge_excluded_subscription_links(d.links, d.db)
  d.countries = helpers.read_countries()
  d.share_cfg = share.read_config(get("watchdog_share_file", "/etc/tproxy-manager/watchdog-share.json"))
  d.active, d.active_by = find_active_entry(d.links, d.status, d.links_path,
    get("watchdog_template_file", "/etc/tproxy-manager/watchdog-outbound.template.jsonc"))
  d.active_hash = d.active and d.active.hash or ""
  d.active_text = d.active and active_source_text(d.db, d.active) or "-"
  d.dpi_enabled = get("watchdog_dpi_enabled", "0") == "1"
  d.dpi_links = d.dpi_enabled and dpi_strategies.load().links or {}
  -- Read only in the mode that has them.
  if get("watchdog_selection_mode", "random") == "stable" then
    local store = require "tproxy_manager.watchdog_quality_store"
    local cfg, listed = store.config(), {}
    for __, entry in ipairs(d.links) do
      if not entry.excluded then listed[entry.hash] = true end
    end
    d.quality = { ratings = store.ratings(cfg), overview = store.overview(cfg, listed), preferred = cfg.preferred }
  end
  d.counts = {}
  for __, entry in ipairs(d.links) do
    local class = entry.excluded and "excluded" or helpers.link_class(entry.state)
    d.counts[class] = (d.counts[class] or 0) + 1
  end
  return d
end

local CLASSES = { ok = true, partial = true, bad = true, unsupported = true, unchecked = true, excluded = true }

-- What the request asks to see: the fields of the list, or what the browser keeps.
function M.params(value)
  local cookie_sort, cookie_size = tostring(http.getcookie(M.COOKIE) or ""):match("^(%a*)%.(%d+)$")
  local function one(name)
    local v = value(name)
    if type(v) == "table" then v = v[1] end
    return v
  end
  local p = {
    sort = one("wl_sort") or cookie_sort,
    size = tonumber(one("wl_size") or cookie_size),
    page = tonumber((tostring(one("wl_page") or ""):match("^%d+$"))) or 1,
    state = trim(one("wl_state") or ""),
    query = trim(one("wl_q") or ""):sub(1, 200),
    focus = trim(one("wl_focus") or ""),
  }
  if p.sort ~= "country" and p.sort ~= "quality" then p.sort = "" end
  if not CLASSES[p.state] then p.state = "" end
  local known = false
  for __, n in ipairs(M.SIZES) do known = known or n == p.size end
  if not known then p.size = M.DEFAULT_SIZE end
  return p
end

-- The same as a query string: the way back to this place of the list after a button.
function M.query(p, over)
  local out = {}
  local function add(name, v)
    if v ~= nil and v ~= "" then out[#out + 1] = name .. "=" .. http.urlencode(tostring(v)) end
  end
  over = over or {}
  local function pick(k) if over[k] ~= nil then return over[k] end return p[k] end
  add("wl_sort", pick("sort"))
  add("wl_size", pick("size") ~= M.DEFAULT_SIZE and pick("size") or nil)
  add("wl_page", pick("page") ~= 1 and pick("page") or nil)
  add("wl_state", pick("state"))
  add("wl_q", pick("query"))
  add("wl_focus", over.focus)
  return table.concat(out, "&")
end

local function works(entry)
  return not entry.excluded and (entry.state or {}).LAST_STATUS == "alive"
end

-- What a link is called where its row is not at hand.
function M.name(d, hash)
  if not d.names then
    d.names = {}
    for __, entry in ipairs(d.links) do
      if not d.names[entry.hash] and not entry.excluded then
        local comment = trim(entry.comment or "")
        d.names[entry.hash] = comment ~= "" and comment or (entry.protocol_label or "") .. " " .. ((entry.raw_link or ""):match("@([^/?#]+)") or "")
      end
    end
  end
  return d.names[hash]
end

function M.view(d, p)
  if p.sort == "quality" and not d.quality then p.sort = "" end
  local list, needle = {}, p.query:lower()
  for i, entry in ipairs(d.links) do
    local fits = p.state == "" or p.state == (entry.excluded and "excluded" or helpers.link_class(entry.state))
    if fits and needle ~= "" then
      local text = table.concat({ entry.comment or "", entry.link or "", entry.protocol_label or "",
        d.countries[entry.hash] or "", table.concat(subscription_sources_for_hash(d.db, entry.hash), " ") }, "\n")
      fits = text:lower():find(needle, 1, true) ~= nil or text:find(p.query, 1, true) ~= nil
    end
    if fits then list[#list + 1] = { entry = entry, index = i } end
  end
  if p.sort == "country" then
    for __, item in ipairs(list) do
      local country = d.countries[item.entry.hash] or ""
      item.key = (works(item.entry) and "0" or "1") .. (country ~= "" and country or "~")
    end
    table.sort(list, function(a, b)
      if a.key ~= b.key then return a.key < b.key end
      return a.index < b.index
    end)
  end
  if p.sort == "quality" then
    local ratings = d.quality.ratings
    table.sort(list, function(a, b)
      local x, y = a.entry, b.entry
      if x.excluded ~= y.excluded then return not x.excluded end
      local first = quality_view.before(ratings[x.hash], ratings[y.hash])
      if first ~= nil then return first end
      return a.index < b.index
    end)
  end
  local v = { total = #list, pages = math.max(1, math.ceil(#list / p.size)), rows = {} }
  v.page = math.min(math.max(1, p.page), v.pages)
  local hash, copy = p.focus:match("^(%x+):?(%d*)$")
  if hash then
    copy = tonumber(copy) or 1
    for i, item in ipairs(list) do
      if item.entry.hash == hash and (item.entry.copy or 1) == copy then
        v.page, v.focus = math.ceil(i / p.size), item.entry
        break
      end
    end
  end
  v.first = (v.page - 1) * p.size + 1
  for i = v.first, math.min(#list, v.first + p.size - 1) do v.rows[#v.rows + 1] = list[i].entry end
  return v
end

local function button(class, name, value, label, extra)
  return string.format('<button class="cbi-button cbi-button-%s"%s%s%s>%s</button>', class,
    name and (' name="' .. name .. '"') or "", value and (' value="' .. pcdata(value) .. '"') or "", extra or "", label)
end

local function row_html(d, p, entry, opts)
  local label, checked = helpers.status_label(entry, pcdata)
  local source_html, excluded = source_badges(d.db, entry), entry.excluded
  local active = d.active_hash ~= "" and entry.hash == d.active_hash
  local class = excluded and "wd-excluded-row" or active and "wd-active-row" or nil
  if excluded then
    label = label .. "<span class='svc-badge'>" .. _("EXCLUDED") .. "</span>"
  elseif active then
    label = label .. "<span class='wd-active-badge'>" .. pcdata(_("ACTIVE")) .. "</span>"
  end
  if d.quality and not excluded and entry.hash ~= "" then
    label = label .. quality_view.badge(d.quality.ratings[entry.hash], entry.hash, M.name(d, entry.hash) or "", d.quality.preferred == entry.hash, _, pcdata)
  end
  local country = d.countries[entry.hash] or ""
  local country_html = country ~= "" and "<span class='wd-country'>" .. pcdata(country) .. "</span>" or "—"

  local mode, selected = d.share_cfg.selection_mode or "all", (d.share_cfg.selected or {})[entry.hash] == true
  local blocked = entry.excluded or entry.hash == ""
  local share_box = string.format(
    "<input class='wd-share-checkbox' type='checkbox' name='share_selected_hash' value='%s' data-share-selected='%s' data-share-blocked='%s'%s%s>",
    pcdata(entry.hash), selected and "1" or "0", blocked and "1" or "0",
    ((mode == "all" and not blocked) or (mode == "selected" and selected)) and " checked" or "",
    (mode ~= "selected" or blocked) and " disabled" or "")

  local link_html = '<span class="wd-clamp">' .. pcdata(entry.link or "") .. "</span>"
  local comment_html = pcdata(entry.comment or "—")
  local actions
  local place = helpers.link_place(entry)
  if opts.edit and opts.edit.entry == entry then
    comment_html = '<input type="hidden" name="wd_edit_hash" value="' .. pcdata(place) .. '"><input type="hidden" name="wd_edit_rev" value="' .. pcdata(d.rev) ..
      '"><div style="color:var(--tpm-muted)">' .. comment_html .. "</div>"
    link_html = '<input type="text" name="wd_edit_link" value="' .. pcdata(opts.edit.text or entry.raw_link or "") .. '" style="width:100%">'
    actions = button("apply", "_wd_edit_save", "1", pcdata(_("Save"))) .. button("reset", "_wd_edit_cancel", "1", pcdata(_("Cancel")))
  else
    local ask = " onclick=\"return confirm('%s')\""
    if excluded then
      actions = button("apply", nil, nil, pcdata(_("Apply")), " disabled") .. button("action", nil, nil, pcdata(_("Check")), " disabled") ..
        button("apply", "_wd_include", entry.hash, pcdata(_("Enable")), ask:format(pcdata(_("Return link to rotation?")))) ..
        button("action", nil, nil, "&uarr;", " disabled") .. button("action", nil, nil, "&darr;", " disabled")
    else
      actions = button("apply", "_wd_apply", entry.hash, pcdata(_("Apply"))) .. button("action", "_wd_test", entry.hash, pcdata(_("Check")))
      if entry.managed then
        actions = actions .. button("remove", "_wd_exclude", entry.hash, pcdata(_("Exclude")), ask:format(pcdata(_("Exclude link from rotation?"))))
      else
        actions = actions .. button("action", "_wd_edit_start", place, pcdata(_("Edit"))) ..
          button("remove", "_wd_delete", place, pcdata(_("Delete")), ask:format(pcdata(_("Delete selected link?"))))
      end
      -- The arrows change the order of the file, so they work only where it is shown.
      local other_order = p.sort ~= "" or p.state ~= "" or p.query ~= ""
      actions = actions ..
        button("action", "_wd_move_up", place, "&uarr;", (other_order or entry.file_index == 1) and " disabled" or "") ..
        button("action", "_wd_move_down", place, "&darr;", (other_order or entry.file_index == d.file_count) and " disabled" or "")
    end
    if d.dpi_enabled and not excluded and dpi_view.offered(entry.raw_link, entry.state, d.dpi_links[entry.hash]) then
      local name = trim(entry.comment)
      if name == "" then name = (entry.protocol_label or "") .. " " .. ((entry.raw_link or ""):match("@([^/?#]+)") or entry.hash) end
      actions = actions .. string.format([[
    <button type="button" class="cbi-button cbi-button-action" data-dpi="%s" data-name="%s" title="%s">%s%s</button>]],
        pcdata(entry.hash), pcdata(name),
        pcdata(d.dpi_links[entry.hash] and _("Works with a DPI bypass strategy:") .. " " .. d.dpi_links[entry.hash] or ""),
        pcdata(_("DPI bypass")), d.dpi_links[entry.hash] and " ✓" or "")
    end
  end

  return string.format([[
<tr%s%s>
  <td data-th="%s">%s</td>
  <td data-th="%s"><span class="svc-badge">%s</span></td>
  <td data-th="%s">%s</td>
  <td data-th="%s" style="text-align:center">%s</td>
  <td data-th="%s">%s</td>
  <td data-th="%s" class="wd-code" title="%s">%s</td>
  <td data-th="%s"><span class="wd-status">%s</span></td>
  <td data-th="%s" class="tpm-num wd-when">%s</td>
  <td class="wd-actions">%s</td>
</tr>]],
    class and (' class="' .. class .. '"') or "", opts.focus == entry and " data-focus" or "",
    pcdata(_("Source")), source_html,
    pcdata(_("Protocol")), pcdata(entry.protocol_label or "-"),
    pcdata(_("Country")), country_html,
    pcdata(_("Shared")), share_box,
    pcdata(_("Comment")), comment_html,
    pcdata(_("Proxy link")), pcdata(entry.raw_link or ""), link_html,
    pcdata(_("Status")), label,
    pcdata(_("Last check")), helpers.when_html(checked, pcdata),
    actions)
end

-- The entry whose row may be edited: the one at this place of this revision of the file,
-- unless the line belongs to a subscription.
function M.editable(d, place, rev)
  if rev == "" or rev ~= d.rev then return nil end
  local i = helpers.find_place(d.links, place)
  local entry = i and d.links[i]
  if not entry or entry.excluded or entry.managed then return nil end
  return entry
end

-- The part the pager replaces: summary, table and pager. `url` builds the address of
-- the page from a query string. `edit` is the open row: { entry, text }.
function M.html(d, p, v, url, edit)
  local out = {}
  local function add(s) out[#out + 1] = s end
  add(string.format([[
<div class="wd-summary">
  %s
  <span class="lbl">%s: <span class="n">%d</span></span>%s
</div>]], helpers.counts_html(d.counts, pcdata), pcdata(_("Links total")), #d.links,
    d.active and string.format([[<a class="wd-jump" href="%s">%s</a>]],
      pcdata(url(M.query(p, { page = 1, state = "", query = "", focus = d.active_hash }))), pcdata(_("Show the active link"))) or ""))
  add("<div class='wd-pane' id='wd-links-pane' tabindex='0' role='region' aria-label='" .. pcdata(_("Proxy link list")) ..
    "'><table class='wd-table wd-wide tpm-cards'><thead><tr><th style='width:10%'>" .. _("Source") .. "</th><th style='width:5.2rem'>" .. _("Protocol") ..
    "</th><th style='width:4.2rem'>" .. _("Country") .. "</th><th style='width:5.2rem'>" .. _("Shared") .. "</th><th style='width:12%'>" .. _("Comment") ..
    "</th><th>" .. _("Proxy link") .. "</th><th style='width:7rem'>" .. _("Status") .. "</th><th style='width:6.2rem'>" .. _("Last check") ..
    "</th><th style='width:12.4rem'>" .. _("Action") .. "</th></tr></thead><tbody>")
  if #v.rows == 0 then
    add("<tr><td colspan='9' style='color:var(--tpm-muted)'>" ..
      pcdata(#d.links == 0 and _("Link list is empty") or _("No links match the filter")) .. "</td></tr>")
  end
  local shown = {}
  for __, entry in ipairs(v.rows) do
    add(row_html(d, p, entry, { edit = edit, focus = v.focus }))
    if not entry.excluded and entry.hash ~= "" then shown[#shown + 1] = entry.hash end
  end
  add("</tbody></table></div>")
  -- Which links the checkboxes of this page speak for: an unmarked box says "no" for its
  -- link, and nothing is said about the links of the other pages.
  shown = table.concat(shown, ",")
  add(string.format('<input type="hidden" name="share_page_hashes" id="wd-share-page" value="%s" data-all="%s">',
    d.share_cfg.selection_mode == "selected" and shown or "", shown))
  add(string.format('<input type="hidden" name="wl_page" value="%d"><input type="hidden" name="wl_rev" value="%s">', v.page, pcdata(d.rev)))
  add("<div class='wd-pager'>")
  add(string.format("<span class='tpm-num'>%s</span>", pcdata(string.format(_("%d–%d of %d"), v.total == 0 and 0 or v.first, v.first + #v.rows - 1, v.total))))
  if v.pages > 1 then
    local function go(page, label, title)
      if page < 1 or page > v.pages or page == v.page then
        return string.format("<span class='cbi-button' aria-disabled='true'%s>%s</span>", page == v.page and " aria-current='page'" or "", label)
      end
      return string.format("<a class='cbi-button cbi-button-action' href='%s' title='%s'>%s</a>", pcdata(url(M.query(p, { page = page }))), pcdata(title), label)
    end
    add(go(v.page - 1, "&larr;", _("Previous page")))
    local last = 0
    for page = 1, v.pages do
      if page == 1 or page == v.pages or math.abs(page - v.page) <= 2 then
        if page - last > 1 then add("<span>…</span>") end
        add(go(page, tostring(page), string.format(_("Page %d"), page)))
        last = page
      end
    end
    add(go(v.page + 1, "&rarr;", _("Next page")))
  end
  add("</div>")
  return table.concat(out, "\n")
end

local function options(list, current)
  local out = {}
  for __, item in ipairs(list) do
    out[#out + 1] = string.format('<option value="%s"%s>%s</option>', pcdata(tostring(item[1])), item[1] == current and " selected" or "", pcdata(item[2]))
  end
  return table.concat(out)
end

-- The controls above the list. They stay when the list below is replaced.
function M.toolbar(p, d)
  local sizes = {}
  local orders = { { "", _("as in the file") }, { "country", _("by country, working first") } }
  if d and d.quality then orders[#orders + 1] = { "quality", _("by rating, the best first") } end
  for __, n in ipairs(M.SIZES) do sizes[#sizes + 1] = { n, tostring(n) } end
  return string.format([[
<div class="wd-sort" id="wd-links-bar">
  <label for="wd-sort">%s</label> <select id="wd-sort" name="wl_sort" autocomplete="off">%s</select>
  <label for="wd-state">%s</label> <select id="wd-state" name="wl_state" autocomplete="off">%s</select>
  <label for="wd-size">%s</label> <select id="wd-size" name="wl_size" autocomplete="off">%s</select>
  <input type="search" id="wd-q" name="wl_q" autocomplete="off" value="%s" placeholder="%s" aria-label="%s">
  <noscript><button class="cbi-button cbi-button-action">%s</button></noscript>
  <span id="wd-links-note" role="status"></span>
</div>]],
    pcdata(_("Order")), options(orders, p.sort),
    pcdata(_("Show")), options({ { "", _("all") }, { "ok", "OK" }, { "partial", _("Partial") }, { "bad", _("Error") },
      { "unsupported", _("Unsupported") }, { "unchecked", _("Not checked") }, { "excluded", _("Excluded") } }, p.state),
    pcdata(_("On a page")), options(sizes, p.size),
    pcdata(p.query), pcdata(_("Name, address, country")), pcdata(_("Search in the list")),
    pcdata(_("Show")))
end

-- What identifies the content of the file for the LINKS_FILE editor: saving compares
-- it, so another change of the file is never overwritten unseen.
function M.content_rev(path)
  if not fs.stat(path) then return "-" end
  return sys.exec("md5sum < " .. utils.shellescape(path) .. " 2>/dev/null"):match("^%x+") or "?"
end

-- { text, rev }, or nil and the reason.
function M.editor_text(path)
  -- The revision first: a change made in between makes it old, not the text.
  local rev = M.content_rev(path)
  if rev == "-" then return { text = "", rev = rev } end
  local text, err = utils.read_file_checked(path)
  if not text then return nil, err end
  return { text = text, rev = rev }
end

return M
