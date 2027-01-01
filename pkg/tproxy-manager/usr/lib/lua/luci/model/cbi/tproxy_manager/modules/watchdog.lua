local cbi = require "luci.cbi"
local SimpleSection, DummyValue = cbi.SimpleSection, cbi.DummyValue

local sys = require "luci.sys"
local http = require "luci.http"
local xml = require "luci.xml"
local jsonc = require "luci.jsonc"
local disp = require "luci.dispatcher"
local helpers = require "luci.model.cbi.tproxy_manager.modules.watchdog_helpers"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local happ_decrypt = require "tproxy_manager.happ_decrypt"
local share = require "tproxy_manager.subscription_share"
local proxy_links = require "tproxy_manager.proxy_links"
local subscription_db = require "tproxy_manager.subscription_db"
local subscription_links = require "tproxy_manager.subscription_links"
local list = require "luci.model.cbi.tproxy_manager.modules.watchdog_links"
local scan_progress = require "tproxy_manager.scan_progress"
local messages = require "tproxy_manager.watchdog_messages"
local dpi_view = require "tproxy_manager.dpi_view"
local quality_view = require "tproxy_manager.watchdog_quality_view"
local fs = require "nixio.fs"
local _ = require "luci.model.cbi.tproxy_manager.i18n"

local pcdata = xml.pcdata

local SUBSCRIPTIONS_SCRIPT = "/usr/bin/tproxy-manager-subscriptions.lua"
local DEFAULT_SUBSCRIPTIONS_FILE = "/etc/tproxy-manager/watchdog-subscriptions.json"
local DEFAULT_CAPTURE_LOG = "/tmp/tproxy-manager-happ-capture.log"
local DEFAULT_SHARE_FILE = "/etc/tproxy-manager/watchdog-share.json"

local function read_file(path)
  return utils.read_file(path)
end

-- Returns the writer's result: callers now branch on it, and swallowing it
-- here made every checked save report a false failure while the file was
-- actually written.
local function write_file(path, data)
  return utils.write_file(path, data or "")
end

local function shellescape(s)
  return utils.shellescape(s)
end

local function trim(s)
  return utils.trim(s)
end

local function parse_int(v, fallback)
  if not v or not tostring(v):match("^%d+$") then return fallback end
  return tonumber(v)
end

-- The timer is stored in seconds and edited in hours. Four decimals are enough for
-- any whole number of seconds to come back unchanged. In the list a number stays
-- on one line with its unit (no-break space).
local function hours_from_seconds(v)
  local text = string.format("%.4f", (tonumber(v) or 0) / 3600):gsub("0+$", ""):gsub("%.$", "")
  return text
end

local function seconds_from_hours(v, fallback)
  v = trim(v):gsub(",", ".")
  if not (v:match("^%d+%.?%d*$") or v:match("^%.%d+$")) then return fallback end
  return math.floor(tonumber(v) * 3600 + 0.5)
end

local function duration_text(v)
  v = math.floor(tonumber(v) or 0)
  local out = {}
  local function add(n, unit) if n > 0 then out[#out + 1] = n .. "\194\160" .. unit end end
  add(math.floor(v / 3600), _("h"))
  add(math.floor(v % 3600 / 60), _("min"))
  add(v % 60, _("sec"))
  return #out > 0 and table.concat(out, " ") or "0 " .. _("h")
end

local function run_cmd_capture(cmd)
  local marker = "__TPM_WD_RC__:"
  local wrapped = string.format("(%s) 2>&1; printf '\\n%s%%s' \"$?\"", cmd, marker)
  local out = sys.exec(wrapped) or ""
  local rc = tonumber(out:match(marker .. "([%-%d]+)%s*$")) or 1
  out = out:gsub("\n?" .. marker .. "[%-%d]+%s*$", "")
  return rc, trim(out)
end

-- lock_pid, when given, tells the script that this process already owns the
-- shared subscription lock, so it runs inside our transaction instead of
-- deadlocking while trying to take the same lock.
local function run_subscription_command(args, lock_pid)
  local parts = {}
  if lock_pid then
    parts[#parts + 1] = "TPM_SUBS_LOCK_PID=" .. shellescape(tostring(lock_pid))
  end
  parts[#parts + 1] = shellescape(SUBSCRIPTIONS_SCRIPT)
  for __, arg in ipairs(args or {}) do
    parts[#parts + 1] = shellescape(arg)
  end
  return run_cmd_capture(table.concat(parts, " "))
end

local subscription_sources_for_hash = list.sources

-- Returns the writer's tri-state so callers can distinguish "not written"
-- from "written but mode not set" instead of always claiming success.
local function write_subscription_db(path, db)
  return write_file(path, jsonc.stringify(subscription_db.normalize(db), true) .. "\n")
end

-- The list and the record of which of its lines belong to subscriptions change together.
-- The database goes first: a request that dies between the two leaves lines that count as
-- the user's, never a line of the user that counts as a subscription's. `write` returns
-- whether the list is the new one; if not, the database is put back.
local function write_with_db(path, db, changed, write)
  if not changed then return write() end
  local was = utils.read_file_checked(path)
  if not was and fs.lstat(path) then return false, "write" end
  local wrote, why = write_subscription_db(path, db)
  if not wrote and why ~= "permissions" then return false, why end
  local done, dwhy = write()
  if not done and dwhy ~= "permissions" then
    if was then write_file(path, was) else fs.remove(path) end
    return done, dwhy
  end
  if not wrote then return false, why end
  return done, dwhy
end

local function next_subscription_id(db)
  local id = tonumber(db.next_id) or 1
  local max_id = 0
  for __, sub in ipairs(db.subscriptions or {}) do
    local sub_id = tonumber(sub.id) or 0
    if sub_id > max_id then max_id = sub_id end
  end
  if id <= max_id then id = max_id + 1 end
  db.next_id = id + 1
  return id
end

local function find_subscription(db, id)
  id = tonumber(id)
  if not id then return nil, nil end
  for idx, sub in ipairs(db.subscriptions or {}) do
    if tonumber(sub.id) == id then return sub, idx end
  end
  return nil, nil
end

local function subscription_source_key(sub)
  return tostring(sub.type or "happ") .. ":" .. tostring(sub.id)
end

local function remove_subscription_sources(db, sub)
  -- The synchronisation that follows takes their lines out of the file.
  local skey = subscription_source_key(sub)
  for hash in pairs(db.links or {}) do subscription_links.detach(db, skey, hash) end
end

local TEMPLATE_CHOICES = {
  {
    id = "vless_outbound",
    key = "watchdog_template_file",
    label = "Xray: VLESS outbound template",
    fallback = "/etc/tproxy-manager/watchdog-outbound.template.jsonc",
    format = "jsonc"
  },
  {
    id = "hy2_outbound",
    key = "watchdog_hysteria_template_file",
    label = "Xray: Hysteria 2 outbound template",
    fallback = "/etc/tproxy-manager/watchdog-hysteria-outbound.template.jsonc",
    format = "jsonc"
  },
  {
    id = "mihomo_vless_outbound",
    key = "watchdog_mihomo_vless_outbound_template_file",
    label = "Mihomo: VLESS outbound template",
    fallback = "/etc/tproxy-manager/watchdog-mihomo-vless-outbound.template.yaml",
    format = "yaml",
    required = { "__NAME__", "__ADDRESS__", "__PORT__", "__UUID__" }
  },
  {
    id = "mihomo_hy2_outbound",
    key = "watchdog_mihomo_hysteria_outbound_template_file",
    label = "Mihomo: Hysteria 2 outbound template",
    fallback = "/etc/tproxy-manager/watchdog-mihomo-hysteria-outbound.template.yaml",
    format = "yaml",
    required = { "__NAME__", "__ADDRESS__", "__PORT__", "__PASSWORD__" }
  },
  {
    id = "singbox_vless_outbound",
    key = "watchdog_singbox_vless_outbound_template_file",
    label = "sing-box: VLESS outbound template",
    fallback = "/etc/tproxy-manager/watchdog-singbox-vless-outbound.template.jsonc",
    format = "jsonc"
  },
  {
    id = "singbox_hy2_outbound",
    key = "watchdog_singbox_hysteria_outbound_template_file",
    label = "sing-box: Hysteria 2 outbound template",
    fallback = "/etc/tproxy-manager/watchdog-singbox-hysteria-outbound.template.jsonc",
    format = "jsonc"
  }
}

local function template_choice_by_id(id)
  id = trim(id)
  for __, choice in ipairs(TEMPLATE_CHOICES) do
    if choice.id == id then return choice end
  end
  return TEMPLATE_CHOICES[1]
end

local function validate_outbound_template(choice, text)
  text = tostring(text or "")
  if choice.format ~= "yaml" then
    if helpers.validate_template_jsonc_text(text) then return true end
    return false, _("Invalid template JSON/JSONC.")
  end
  if trim(text) == "" or text:find("\0", 1, true) then
    return false, _("Invalid YAML template.")
  end
  if text:find("__GENERATED_OUTBOUND__", 1, true) then return true end
  for __, placeholder in ipairs(choice.required or {}) do
    if not text:find(placeholder, 1, true) then
      return false, _("Required template placeholder is missing:") .. " " .. placeholder
    end
  end
  return true
end

local function parse_capture_headers(path)
  local headers = {}
  local raw = read_file(path)
  local in_headers = false
  local aliases = {
    ["user-agent"] = "User-Agent",
    ["accept-encoding"] = "Accept-Encoding",
    ["connection"] = "Connection",
    ["x-device-os"] = "X-Device-Os",
    ["x-device-locale"] = "X-Device-Locale",
    ["x-device-model"] = "X-Device-Model",
    ["x-ver-os"] = "X-Ver-Os",
    ["x-hwid"] = "X-Hwid",
    ["x-real-ip"] = "X-Real-Ip",
    ["x-forwarded-for"] = "X-Forwarded-For",
  }
  for line in (raw .. "\n"):gmatch("([^\n]*)\n") do
    line = trim(line)
    if line == "HTTP HEADERS:" then
      in_headers = true
    elseif line == "REQUEST BODY:" then
      break
    elseif in_headers and line ~= "" then
      local name, value = line:match("^([^:]+):%s*(.*)$")
      if name and value then
        local key = aliases[trim(name):lower()] or trim(name)
        headers[key] = value
      end
    end
  end
  return headers
end

local function capture_url(token, port)
  if token == "" then return "" end
  local host = http.getenv("HTTP_HOST") or "192.168.1.1"
  host = host:gsub(":%d+$", "")
  port = tostring(port or "18088")
  return "http://" .. host .. ":" .. port .. "/" .. token
end

local function public_luci_url(...)
  local scheme = trim(http.getenv("REQUEST_SCHEME"))
  if scheme ~= "http" and scheme ~= "https" then
    scheme = http.getenv("HTTPS") == "on" and "https" or "http"
  end
  local host = http.getenv("HTTP_HOST") or "192.168.1.1"
  return scheme .. "://" .. host .. disp.build_url(...)
end

local function subscription_enabled(sub)
  return sub.enabled == true or sub.enabled == "1" or sub.enabled == 1
end

local function default_happ_headers(captured)
  captured = captured or {}
  return {
    ["User-Agent"] = captured["User-Agent"] or "Happ/3.13.0",
    ["X-Device-Os"] = captured["X-Device-Os"] or "Android",
    ["X-Device-Locale"] = captured["X-Device-Locale"] or "ru",
    ["X-Device-Model"] = captured["X-Device-Model"] or "ELP-NX1",
    ["X-Ver-Os"] = captured["X-Ver-Os"] or "15",
    ["Accept-Encoding"] = captured["Accept-Encoding"] or "gzip",
    ["Connection"] = captured["Connection"] or "close",
    ["X-Hwid"] = captured["X-Hwid"] or "",
    ["X-Real-Ip"] = captured["X-Real-Ip"] or "",
    ["X-Forwarded-For"] = captured["X-Forwarded-For"] or "",
  }
end

local function collect_subscription_form(existing)
  existing = existing or {}
  local typ = trim(http.formvalue("sub_type"))
  if typ ~= "happ" and typ ~= "json" then typ = "happ" end
  return {
    id = tonumber(http.formvalue("sub_id")) or existing.id,
    type = typ,
    name = trim(http.formvalue("sub_name")),
    enabled = http.formvalue("sub_enabled") and true or false,
    url = trim(http.formvalue("sub_url")),
    timeout = parse_int(http.formvalue("sub_timeout"), 30),
    refresh_interval = seconds_from_hours(http.formvalue("sub_refresh_hours"), tonumber(existing.refresh_interval) or 10800),
    headers = {
      ["User-Agent"] = trim(http.formvalue("sub_h_user_agent")),
      ["X-Device-Os"] = trim(http.formvalue("sub_h_device_os")),
      ["X-Device-Locale"] = trim(http.formvalue("sub_h_device_locale")),
      ["X-Device-Model"] = trim(http.formvalue("sub_h_device_model")),
      ["X-Ver-Os"] = trim(http.formvalue("sub_h_ver_os")),
      ["Accept-Encoding"] = trim(http.formvalue("sub_h_accept_encoding")),
      ["Connection"] = trim(http.formvalue("sub_h_connection")),
      ["X-Hwid"] = trim(http.formvalue("sub_h_hwid")),
      ["X-Real-Ip"] = trim(http.formvalue("sub_h_real_ip")),
      ["X-Forwarded-For"] = trim(http.formvalue("sub_h_forwarded_for")),
    },
    extra_headers = trim(http.formvalue("sub_extra_headers")),
    last_update = existing.last_update,
    last_update_human = existing.last_update_human,
    last_status = existing.last_status,
    last_error = existing.last_error,
    last_count = existing.last_count,
    last_response_type = existing.last_response_type,
  }
end

local function render(ctx)
  local m = ctx.m
  local uci = ctx.uci
  local PKG = ctx.PKG
  local service_block = ctx.service_block
  local set_err, set_info = ctx.set_err, ctx.set_info

  local getu = utils.main_options(uci, PKG)

  local links_path = getu("watchdog_links_file", "/etc/tproxy-manager/watchdog.links")
  local subscriptions_path = getu("watchdog_subscriptions_file", DEFAULT_SUBSCRIPTIONS_FILE)
  local share_file = getu("watchdog_share_file", DEFAULT_SHARE_FILE)
  local capture_log = getu("watchdog_happ_capture_log", DEFAULT_CAPTURE_LOG)
  local capture_defaults = nil
  local show_capture_details = false
  local happ_decrypt_input = http.formvalue("happ_decrypt_input") or ""
  local happ_decrypt_output = ""
  local happ_decrypt_open = false

  math.randomseed(os.time())

  if http.formvalue("_happ_decrypt_clear") == "1" then
    happ_decrypt_input = ""
    happ_decrypt_output = ""
    happ_decrypt_open = true
  elseif http.formvalue("_happ_decrypt_run") == "1" then
    happ_decrypt_input = tostring(happ_decrypt_input or ""):gsub("\r\n", "\n")
    happ_decrypt_output = happ_decrypt.decrypt_lines(happ_decrypt_input)
    if happ_decrypt_output == "" then
      happ_decrypt_output = _("Error: no data to decrypt")
    end
    happ_decrypt_open = true
  end

  if http.formvalue("_sub_start_capture") == "1" then
    local ttl = parse_int(http.formvalue("happ_capture_start_ttl"), parse_int(getu("watchdog_happ_capture_ttl", "600"), 600))
    if ttl < 1 then ttl = 600 end
    local port = parse_int(http.formvalue("happ_capture_start_port"), parse_int(getu("watchdog_happ_capture_port", "18088"), 18088))
    if port < 1 or port > 65535 then port = 18088 end
    local form_capture_log = trim(http.formvalue("happ_capture_start_log"))
    if form_capture_log ~= "" then
      if not utils.is_abs_path(form_capture_log) then
        set_err(_("Capture log path must be absolute."))
        helpers.redirect_watchdog()
        return m
      end
      capture_log = form_capture_log
    end
    local rc, out = run_subscription_command({ "capture-start", tostring(ttl), tostring(port), capture_log })
    if rc == 0 then
      set_err(nil)
      set_info(_("Happ capture enabled. Copy the link from the subscriptions block and open it from the phone.") .. "\n" .. out)
    else
      set_err(out ~= "" and messages.subscription(out, _) or _("Failed to start Happ capture."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_sub_stop_capture") == "1" then
    local rc, out = run_subscription_command({ "capture-stop" })
    if rc == 0 then
      set_err(nil)
      set_info(_("Happ capture disabled."))
    else
      set_err(out ~= "" and messages.subscription(out, _) or _("Failed to stop Happ capture."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_sub_fill_happ_capture") == "1" then
    capture_defaults = parse_capture_headers(capture_log)
    show_capture_details = true
    if next(capture_defaults) then
      set_err(nil)
      set_info(_("Happ fields were filled from the last capture request. Check the subscription URL and save the subscription."))
    else
      set_err(_("Capture log does not contain saved headers."))
    end
  end

  if http.formvalue("_sub_show_capture") == "1" then
    show_capture_details = true
  end

  -- A share token guards real proxy credentials, so it must come from a
  -- CSPRNG. There is deliberately NO math.random fallback: a predictable
  -- token would look identical to a strong one in the UI while being
  -- brute-forceable, so failing to read 32 bytes from /dev/urandom aborts
  -- the operation instead of silently downgrading the guarantee.
  -- Returns nil on failure; every caller must handle that.
  local function generate_share_token()
    local fh = io.open("/dev/urandom", "rb")
    if not fh then return nil end
    local raw = fh:read(32)
    fh:close()
    if not raw or #raw ~= 32 then return nil end
    return (raw:gsub(".", function(c) return string.format("%02x", c:byte()) end))
  end

  -- save_uci_and_file: one checked transaction for the "set a path in UCI +
  -- write that file" pattern used by the template and links editors. All
  -- three results (uci:set, file write, commit) used to be discarded and the
  -- UI reported success unconditionally.
  -- Returns true on success, or false plus a message.
  local function save_uci_and_file(key, path, text, ok_message)
    -- On-disk snapshot, like every other transaction here: the in-memory copy
    -- this used to hold died with the request, so a CGI killed between the file
    -- write and the commit left the previous template nowhere at all.
    local store, serr = utils.snapshot_begin("tmpl")
    if store then
      local ok_s, aerr = utils.snapshot_add(store, path)
      if not ok_s then serr = aerr; utils.snapshot_discard(store); store = nil end
    end
    if not store then
      return false, _("Failed to save settings.") .. "\n" ..
        string.format(_("Could not create a rollback snapshot: %s"), tostring(serr or "unknown error"))
    end

    if not utils.uci_stage(uci, PKG, "main", key, path) then
      uci:revert(PKG)
      utils.snapshot_discard(store)
      return false, _("Failed to save settings.")
    end

    -- Armed before the first live write: from here on a crash must leave the
    -- snapshot behind instead of having it swept as harmless.
    local armed, aerr = utils.snapshot_arm(store)
    if not armed then
      uci:revert(PKG)
      utils.snapshot_discard(store)
      return false, _("Failed to save settings.") .. "\n" ..
        string.format(_("Could not create a rollback snapshot: %s"), tostring(aerr or ""))
    end

    local wrote, wwhy = write_file(path, text)
    if not wrote and wwhy ~= "permissions" then
      -- The file was NOT replaced, so undoing the staged UCI is correct.
      uci:revert(PKG)
      utils.snapshot_discard(store)
      return false, _("Failed to save settings.")
    end

    local ok_commit, why = utils.commit_uci(uci, PKG)
    if not ok_commit and why == "commit" then
      uci:revert(PKG)
      -- Restoring the previous file is itself checked: silently failing here
      -- would leave the new content on disk under the old configuration.
      local failed = utils.snapshot_restore(store)
      if #failed > 0 then
        local msg = _("Failed to save settings, and the previous file could not be restored:").." " .. path
        if failed[1].state == "permissions" then
          msg = _("Failed to save settings; the previous file was restored but its permissions could not be secured:").." " .. path
        else
          local kept = utils.snapshot_keep(store)
          if kept then
            msg = msg .. "\n" .. string.format(_("The previous contents are kept here: %s"), kept)
          end
        end
        if failed[1].state == "permissions" then utils.snapshot_discard(store) end
        return false, msg
      end
      utils.snapshot_discard(store)
      return false, _("Failed to save settings.")
    end

    utils.snapshot_discard(store)
    if not wrote and wwhy == "permissions" then
      return false, _("Settings saved, but the configuration file permissions could not be secured.")
    end
    if not ok_commit then
      -- Committed, only the chmod failed: the save stands, report the
      -- permissions problem rather than pretending nothing happened.
      return false, _("Settings saved, but the configuration file permissions could not be secured.")
    end
    return true, ok_message
  end

  -- share_rollback: put the shared JSON back from its on-disk snapshot and
  -- turn the outcome into a message. The snapshot directory is kept only when
  -- the file could NOT be restored - it is then the only copy left.
  local function share_rollback(store, path)
    local failed = utils.snapshot_restore(store)
    if #failed == 0 then
      utils.snapshot_discard(store)
      return _("Failed to save shared subscription settings.")
    end
    local f = failed[1]
    if f.state == "permissions" then
      utils.snapshot_discard(store)
      return _("Failed to save shared subscription settings; the previous file was restored but its permissions could not be secured:").." " .. path
    end
    return _("Failed to save shared subscription settings, and the previous file could not be restored:").." " .. path ..
      "\n" .. string.format(_("The previous contents are kept here: %s"), utils.snapshot_keep(store) or store.dir)
  end

  -- report_links_write: single place that turns write_links' tri-state
  -- into a message. Every link mutation used to discard the result and show
  -- "Link added/updated/deleted" even when nothing reached the disk.
  local function report_links_write(wrote, wwhy, ok_message)
    if wrote then
      set_err(nil); set_info(ok_message)
    elseif wwhy == "permissions" then
      set_info(nil)
      set_err(_("Settings saved, but the configuration file permissions could not be secured."))
    else
      set_info(nil)
      set_err(_("Failed to save settings."))
    end
  end

  if http.formvalue("_share_rotate_token") == "1" then
    -- An old token is invalidated the moment a new one is saved, so any URL
    -- shared before the rotation stops working immediately.
    local new_token = generate_share_token()
    if not new_token then
      set_info(nil)
      set_err(_("Could not read enough randomness to generate a secure token."))
      helpers.redirect_watchdog()
      return m
    end
    -- Checked: committing a set that never landed would persist a
    -- half-formed configuration and report success.
    if not uci:set(PKG, "main", "watchdog_share_token", new_token) then
      uci:revert(PKG)
      set_info(nil)
      set_err(_("Failed to save the new token."))
      helpers.redirect_watchdog()
      return m
    end
    local committed, why = utils.commit_uci(uci, PKG)
    if committed then
      set_err(nil)
      set_info(_("Shared subscription token rotated. Update it on any client using the old link."))
    elseif why == "permissions" then
      set_info(nil)
      set_err(_("Settings saved, but the configuration file permissions could not be secured."))
    else
      set_info(nil)
      set_err(_("Failed to save the new token."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_share_save") == "1" then
    local mode = trim(http.formvalue("share_selection_mode"))
    local path = trim(http.formvalue("watchdog_share_file"))
    -- Anything that is not an explicit "public" is treated as token auth, the
    -- same way the endpoint decides. Defaulting the other way round is how an
    -- unset value ended up serving the list to anyone.
    local auth_mode = trim(http.formvalue("watchdog_share_auth_mode"))
    if auth_mode ~= "public" then auth_mode = "token" end
    local current_cfg = share.read_config(path ~= "" and path or share_file)
    local selected = current_cfg.selected or {}
    if mode ~= "selected" then mode = "all" end
    if path == "" then
      set_err(_("Shared subscription file path is required."))
    elseif not utils.is_abs_path(path) then
      set_err(_("Shared subscription file path must be absolute."))
    else
      if mode == "selected" then
        local allowed, kept = {}, {}
        for __, entry in ipairs(helpers.parse_links_file(links_path)) do
          if entry.hash and entry.hash ~= "" then allowed[entry.hash] = true end
        end
        for hash in pairs(selected) do if allowed[hash] then kept[hash] = true end end
        selected = kept
        -- Only what the user saw is changed: the boxes of the shown page, then the marks
        -- made on other pages ("+hash" and "-hash").
        for hash in tostring(http.formvalue("share_page_hashes") or ""):gmatch("%x+") do selected[hash:lower()] = nil end
        local values = http.formvalue("share_selected_hash")
        if type(values) ~= "table" then values = values and { values } or {} end
        for __, hash in ipairs(values) do
          hash = trim(hash):lower()
          if allowed[hash] then selected[hash] = true end
        end
        for sign, hash in tostring(http.formvalue("share_changes") or ""):gmatch("([+-])(%x+)") do
          hash = hash:lower()
          selected[hash] = sign == "+" and allowed[hash] or nil
        end
      end
      -- Transactional: the JSON file and UCI must move together.
      -- The token is generated FIRST: if entropy is unavailable we must
      -- fail before the JSON is rewritten, otherwise disk would already
      -- hold the new config while the operation reports failure.
      local pending_token = nil
      if auth_mode == "token" and trim(getu("watchdog_share_token", "")) == "" then
        pending_token = generate_share_token()
        if not pending_token then
          set_info(nil)
          set_err(_("Could not read enough randomness to generate a secure token."))
          helpers.redirect_watchdog()
          return m
        end
      end
      -- Existence is captured with stat, not by content: an existing but
      -- EMPTY file must be restored as an empty file rather than deleted on
      -- rollback. The mode travels with it so a rollback cannot silently
      -- loosen the permissions of a file holding proxy links.
      local share_store, share_serr = utils.snapshot_begin("share")
      if share_store then
        local ok_s, aerr = utils.snapshot_add(share_store, path)
        if not ok_s then share_serr = aerr; utils.snapshot_discard(share_store); share_store = nil end
      end
      if not share_store then
        set_info(nil)
        set_err(_("Failed to save shared subscription settings.") .. "\n" ..
          string.format(_("Could not create a rollback snapshot: %s"), tostring(share_serr or "")))
        helpers.redirect_watchdog()
        return m
      end
      local share_armed, share_aerr = utils.snapshot_arm(share_store)
      if not share_armed then
        utils.snapshot_discard(share_store)
        set_info(nil)
        set_err(_("Failed to save shared subscription settings.") .. "\n" ..
          string.format(_("Could not create a rollback snapshot: %s"), tostring(share_aerr or "")))
        helpers.redirect_watchdog()
        return m
      end
      local saved, save_why = share.write_config(path, {
        version = 1,
        selection_mode = mode,
        selected = selected,
      })
      -- "permissions" means the JSON IS on disk - only chmod failed. Aborting
      -- here used to leave the new file in place while reporting failure and
      -- rolling nothing back, so UCI and disk drifted apart. The transaction
      -- continues and the warning is carried to the final message.
      local share_perm_warning = false
      if not saved then
        if save_why ~= "permissions" then
          utils.snapshot_discard(share_store)
          set_info(nil)
          set_err(_("Failed to save shared subscription settings."))
          helpers.redirect_watchdog()
          return m
        end
        share_perm_warning = true
      end
      -- Every staged set is checked: a failure here must undo the JSON
      -- write too, otherwise disk and UCI drift apart.
      local staged =
        utils.uci_stage(uci, PKG, "main", "watchdog_share_enabled", http.formvalue("watchdog_share_enabled") and "1" or "0")
        and utils.uci_stage(uci, PKG, "main", "watchdog_share_file", path)
        and utils.uci_stage(uci, PKG, "main", "watchdog_share_auth_mode", auth_mode)
      if not staged then
        uci:revert(PKG)
        set_info(nil)
        set_err(share_rollback(share_store, path))
        helpers.redirect_watchdog()
        return m
      end
      -- Switching into token mode with no token yet would otherwise leave
      -- the feature silently non-functional (every URL 404s) until the
      -- user notices and clicks "Generate / rotate token" separately.
      -- Uses the token generated BEFORE the JSON was rewritten. Generating
      -- it again here would defeat that ordering: a second /dev/urandom
      -- read could fail after the file is already on disk, leaving the new
      -- config committed to disk while the operation reports failure.
      if pending_token then
        if not utils.uci_stage(uci, PKG, "main", "watchdog_share_token", pending_token) then
          uci:revert(PKG)
          set_info(nil)
          set_err(share_rollback(share_store, path))
          helpers.redirect_watchdog()
          return m
        end
      end
      local committed, why = utils.commit_uci(uci, PKG)
      if committed and not share_perm_warning then
        utils.snapshot_discard(share_store)
        set_err(nil)
        set_info(_("Shared subscription settings saved."))
      elseif committed or why == "permissions" then
        -- UCI is already durable here: rolling the JSON back would be the
        -- corrupting move, not the safe one. Report the real problem, and
        -- name the shared file when it is the one left unsecured.
        utils.snapshot_discard(share_store)
        set_info(nil)
        if share_perm_warning then
          set_err(_("Shared subscription settings saved, but the file permissions could not be secured:").." " .. path)
        else
          set_err(_("Settings saved, but the configuration file permissions could not be secured."))
        end
      else
        -- Not committed - roll the JSON back so file and UCI cannot drift
        -- apart, and report if THAT failed too.
        uci:revert(PKG)
        set_info(nil)
        set_err(share_rollback(share_store, path))
      end
      helpers.redirect_watchdog()
      return m
    end
  end

  -- rollback_incomplete_message: one wording for every transaction that could
  -- not undo itself, and it always names the kept snapshot directory — that
  -- directory is the only remaining copy of the previous state.
  local function rollback_incomplete_message(head, failed, store)
    local names = {}
    for __, f in ipairs(failed) do
      names[#names + 1] = f.path .. (f.state == "permissions" and " (mode)" or "")
    end
    local msg = head .. "\n" .. string.format(
      _("ROLLBACK INCOMPLETE: the previous state of these files could not be restored: %s"),
      table.concat(names, ", "))
    local kept = utils.snapshot_keep(store)
    if kept then
      msg = msg .. "\n" .. string.format(_("The previous contents are kept here: %s"), kept)
    end
    return msg
  end

  -- The database, or nil after saying why: nothing may be written in its place then.
  local function usable_db()
    local db, why = subscription_db.load(subscriptions_path)
    if not db then set_info(nil); set_err(list.db_problem(subscriptions_path, why)) end
    return db
  end

  -- The subscription database is also written by background fetch runs, which
  -- take /var/lock/tproxy-manager/watchdog.lock. Editing it here without that
  -- lock meant a fetch that finished mid-request had its results overwritten
  -- by the copy this request had read before it started.
  -- Returns (locked, result). The two are kept separate on purpose: a handler
  -- body may legitimately return nil or false, so a single return value could
  -- not tell "the lock was busy" from "the body ran and said no" - and the
  -- caller would redirect a second time on top of the redirect issued here.
  local function with_subscription_lock(fn)
    local lock, lerr = utils.lock_acquire(utils.SUBSCRIPTIONS_LOCK)
    if not lock then
      set_info(nil)
      if lerr == "busy" then
        set_err(_("The subscription list is busy with another operation. Try again in a moment."))
      else
        set_err(_("Failed to save settings.") .. " " .. tostring(lerr))
      end
      helpers.redirect_watchdog()
      return false
    end
    local ok, res = pcall(fn, lock)
    -- Released on the error path too: an escaping error must not leave the
    -- lock held until its owner pid disappears.
    lock.release()
    if not ok then error(res, 0) end
    return true, res
  end

  if http.formvalue("_sub_save") == "1" then
    -- Validation runs before the lock: a rejected form must not make a
    -- concurrent fetch wait.
    local probe = usable_db()
    if not probe then helpers.redirect_watchdog(); return m end
    local probe_id = tonumber(http.formvalue("sub_id"))
    local probe_sub = collect_subscription_form(probe_id and find_subscription(probe, probe_id) or nil)
    if probe_sub.url == "" then
      set_err(_("Subscription URL is required."))
    elseif probe_sub.timeout < 1 then
      set_err(_("Subscription timeout must be at least 1 second."))
    elseif probe_sub.refresh_interval < 1 then
      set_err(_("Subscription refresh timer must be at least 1 second."))
    else
      local locked = with_subscription_lock(function()
        -- Re-read INSIDE the lock: the copy fetched for validation may
        -- already be stale, and writing it back would drop whatever a fetch
        -- committed in the meantime.
        local db = usable_db()
        if not db then return end
        local id = tonumber(http.formvalue("sub_id"))
        local existing = id and find_subscription(db, id) or nil
        if id and not existing then
          -- The entry disappeared between the form being rendered and this
          -- save — a concurrent delete. Falling through would re-create it
          -- under a fresh id, silently resurrecting what the other operation
          -- removed.
          set_info(nil); set_err(_("Subscription not found."))
          return
        end
        local sub = collect_subscription_form(existing)
        if existing then
          sub.id = existing.id
          local _unused, idx = find_subscription(db, existing.id)
          db.subscriptions[idx] = sub
        else
          sub.id = next_subscription_id(db)
          db.subscriptions[#db.subscriptions + 1] = sub
        end

        local store, serr = utils.snapshot_begin("sub-save")
        if store then
          local ok, aerr = utils.snapshot_add(store, subscriptions_path)
          if not ok then serr = aerr; utils.snapshot_discard(store); store = nil end
        end
        if not store then
          set_info(nil)
          set_err(_("Failed to save settings.") .. "\n" ..
            string.format(_("Could not create a rollback snapshot: %s"), tostring(serr or "unknown error")))
          return
        end

        local armed, aerr = utils.snapshot_arm(store)
        if not armed then
          utils.snapshot_discard(store)
          set_info(nil)
          set_err(_("Failed to save settings.") .. "\n" ..
            string.format(_("Could not create a rollback snapshot: %s"), tostring(aerr or "")))
          return
        end

        local wrote, wwhy = write_subscription_db(subscriptions_path, db)
        if not wrote and wwhy ~= "permissions" then
          local failed = utils.snapshot_restore(store)
          if #failed > 0 then
            set_info(nil)
            set_err(rollback_incomplete_message(_("Failed to save settings."), failed, store))
            return
          end
          utils.snapshot_discard(store)
          set_info(nil); set_err(_("Failed to save settings."))
          return
        end

        utils.snapshot_discard(store)
        if wrote then
          set_err(nil); set_info(_("Subscription saved."))
        else
          set_info(nil); set_err(_("Settings saved, but the configuration file permissions could not be secured."))
        end
      end)
      -- with_subscription_lock already redirected when the lock was busy;
      -- redirecting again would emit a second Location header.
      if locked then helpers.redirect_watchdog() end
      return m
    end
  end

  if http.formvalue("_sub_delete") then
    local locked, found = with_subscription_lock(function(lock)
      -- Read inside the lock: a fetch that completed since the page was
      -- rendered must be part of what we edit, not something we overwrite.
      local db = usable_db()
      if not db then return true end
      local sub, idx = find_subscription(db, http.formvalue("_sub_delete"))
      if not (sub and idx) then return false end

      -- Deleting a subscription touches TWO files: the database and the links
      -- file that sync-links rewrites from it. Both are copied to a private
      -- 0700 directory BEFORE anything changes, so the previous state exists
      -- outside this process even if it dies mid-transaction.
      local store, serr = utils.snapshot_begin("sub-delete")
      if store then
        for __, path in ipairs({ subscriptions_path, links_path }) do
          if not store then break end
          local ok, aerr = utils.snapshot_add(store, path)
          if not ok then serr = aerr; utils.snapshot_discard(store); store = nil end
        end
      end
      if not store then
        set_info(nil)
        set_err(_("Failed to delete the subscription.") .. "\n" ..
          string.format(_("Could not create a rollback snapshot: %s"), tostring(serr or "unknown error")))
        return true
      end

      local armed, aerr = utils.snapshot_arm(store)
      if not armed then
        utils.snapshot_discard(store)
        set_info(nil)
        set_err(_("Failed to delete the subscription.") .. "\n" ..
          string.format(_("Could not create a rollback snapshot: %s"), tostring(aerr or "")))
        return true
      end

      remove_subscription_sources(db, sub)
      table.remove(db.subscriptions, idx)
      local wrote, wwhy = write_subscription_db(subscriptions_path, db)
      if not wrote and wwhy ~= "permissions" then
        -- The database was not written: the subscription is still there, so
        -- do not resync links or claim it was deleted.
        utils.snapshot_discard(store)
        set_info(nil); set_err(_("Failed to save settings."))
        return true
      end

      -- The resync result decides whether the deletion actually completed;
      -- it used to be discarded, so a failed sync-links still reported
      -- "Subscription deleted" with the dead links left in place. It runs
      -- under OUR lock - the pid is passed so the script joins this
      -- transaction instead of blocking on the lock we already hold.
      local sync_rc, sync_out = run_subscription_command({ "sync-links" }, lock.pid)
      if sync_rc ~= 0 then
        local failed = utils.snapshot_restore(store)
        set_info(nil)
        if #failed > 0 then
          set_err(rollback_incomplete_message(_("Failed to delete the subscription."), failed, store) ..
            (sync_out ~= "" and ("\n" .. messages.subscription(sync_out, _)) or ""))
        else
          utils.snapshot_discard(store)
          set_err(_("Failed to delete the subscription: the link list could not be resynchronised; the previous state was restored.") ..
            (sync_out ~= "" and ("\n" .. messages.subscription(sync_out, _)) or ""))
        end
        return true
      end

      utils.snapshot_discard(store)
      if wrote then
        set_err(nil); set_info(_("Subscription deleted."))
      else
        set_info(nil); set_err(_("Settings saved, but the configuration file permissions could not be secured."))
      end
      return true
    end)
    if not locked then return m end
    if found then
      helpers.redirect_watchdog()
      return m
    end
    set_err(_("Subscription not found."))
  end

  if http.formvalue("_sub_fetch") then
    local id = trim(http.formvalue("_sub_fetch"))
    local rc, out = run_subscription_command({ "fetch", id })
    if rc == 0 then set_info(_("Subscription updated:").." " .. id .. (out ~= "" and (", " .. _("links:") .. " " .. out) or "")) else set_err(out ~= "" and messages.subscription(out, _) or (_("Failed to update subscription:").." " .. id)) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_sub_fetch_all") == "1" then
    local rc, out = run_subscription_command({ "fetch-all" })
    local total, good, bad = out:match("(%d+)%D+(%d+)%D+(%d+)%s*$")
    if total then
      out = string.format(_("Subscriptions updated: %d, ok: %d, failed: %d"), tonumber(total), tonumber(good), tonumber(bad))
    else
      out = messages.subscription(out, _)
    end
    if rc == 0 then set_info(out ~= "" and out or _("Subscriptions updated.")) else set_err(out ~= "" and out or _("Failed to update subscriptions.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_sub_edit_start") then
    helpers.redirect_watchdog("sub_edit_id=" .. http.urlencode(trim(http.formvalue("_sub_edit_start"))))
    return m
  end

  if http.formvalue("_sub_edit_cancel") == "1" then
    -- Drop any banner from the previous action: a cancel that leaves the
    -- earlier "saved" message on screen reads as if it had saved something.
    set_err(nil); set_info(nil)
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_save_settings") == "1" then
    if helpers.save_watchdog_settings(ctx) then
      helpers.redirect_watchdog()
      return m
    end
  end

  if http.formvalue("_watchdog_save_template") == "1" then
    local choice = template_choice_by_id(http.formvalue("watchdog_template_kind"))
    local path = trim(http.formvalue("watchdog_template_path"))
    local text = http.formvalue("watchdog_template_text") or ""
    if path == "" then
      set_err(_("Template file path is required."))
    elseif not utils.is_abs_path(path) then
      set_err(_("Template file path must be absolute."))
    else
      local valid, validation_err = validate_outbound_template(choice, text)
      if not valid then
        set_err(validation_err)
      else
        -- Uses the same checked transaction as every other editor instead of
        -- its own hand-rolled copy: the local version treated the writer's
        -- "permissions" status as "not written" and rolled back a file that
        -- had in fact already been replaced.
        local okc, msg = save_uci_and_file(choice.key, path, text,
          _("Watchdog template saved:").." " .. path)
        if okc then set_err(nil); set_info(msg) else set_info(nil); set_err(msg) end
        helpers.redirect_watchdog("watchdog_template_kind=" .. http.urlencode(choice.id))
        return m
      end
    end
  end

  -- What the editor of the links file shows after a refused save: the text the user
  -- typed, never lost, and the revision it may be saved over next time.
  local editor_draft
  if http.formvalue("_watchdog_save_links_text") == "1" then
    local path = trim(http.formvalue("watchdog_links_file"))
    local text = http.formvalue("watchdog_links_text")
    local opened_rev = trim(http.formvalue("watchdog_links_rev"))
    if text == nil or opened_rev == "" then
      -- No field is not an empty list: the editor was never opened.
      set_info(nil); set_err(_("The LINKS_FILE editor was not loaded, nothing was saved. Open it and try again."))
      helpers.redirect_watchdog()
      return m
    end
    text = text:gsub("\r\n", "\n")
    local ok, bad_line = helpers.validate_links_text(text)
    local problem
    if path == "" then
      problem = _("LINKS_FILE path is required.")
    elseif not utils.is_abs_path(path) then
      problem = _("LINKS_FILE path must be absolute.")
    elseif not ok then
      problem = _("Invalid line in LINKS_FILE:") .. " " .. tostring(bad_line)
    else
      local locked, conflict = with_subscription_lock(function()
        local now_rev = list.content_rev(links_path)
        if now_rev ~= opened_rev then return now_rev end
        local body = text ~= "" and (text:gsub("\n*$", "") .. "\n") or ""
        local db, why = subscription_db.load(subscriptions_path)
        -- The typed text stays in the editor, for the same revision.
        if not db then problem = list.db_problem(subscriptions_path, why); return now_rev end
        local old, new = subscription_links.split(utils.read_file(links_path)), subscription_links.split(body)
        local owned = subscription_links.follow(old, subscription_links.owned(db, old), new)
        local okc, msg
        local kept = write_with_db(subscriptions_path, db, subscription_links.record(db, new, owned), function()
          okc, msg = save_uci_and_file("watchdog_links_file", path, body, _("LINKS_FILE saved:") .. " " .. path)
          return okc or utils.read_file(path) == body
        end)
        if okc and not kept then
          okc, msg = false, _("Settings saved, but the configuration file permissions could not be secured.")
        end
        if okc then set_err(nil); set_info(msg) else set_info(nil); set_err(msg or _("Failed to save settings.")) end
      end)
      if not locked then return m end
      if not conflict then helpers.redirect_watchdog(); return m end
      opened_rev = conflict
      problem = problem or _("LINKS_FILE has changed since the editor was opened. Nothing was saved: your text is kept below, compare it with the list. Saving again replaces the current file.")
    end
    set_info(nil); set_err(problem)
    editor_draft = { path = path, text = text, rev = opened_rev }
  end

  if http.formvalue("_watchdog_clear_log") == "1" then
    -- The writer's result decides what to report: clearing the banner and
    -- redirecting regardless read as success even when nothing was written.
    local cleared, cwhy = helpers.clear_watchdog_log()
    if cleared then
      set_err(nil); set_info(_("Watchdog log cleared."))
    elseif cwhy == "permissions" then
      set_info(nil)
      set_err(_("Settings saved, but the configuration file permissions could not be secured."))
    else
      set_info(nil); set_err(_("Failed to clear the log."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_once") == "1" then
    -- At the failure threshold this check goes on to a rotation.
    local rc, out = helpers.run_watchdog_command_waiting({ "once" })
    if not rc then
      set_err(nil)
      set_info(_("The check is still running in the background: servers are being tried in turn. The result will appear in the Watchdog log and under Last result."))
    elseif rc == 0 then set_info(out ~= "" and out or _("Watchdog check completed.")) else set_err(out ~= "" and out or _("Watchdog check failed.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_reset") == "1" then
    local rc, out = helpers.run_watchdog_command({ "reset" })
    if rc == 0 then set_info(out ~= "" and out or _("Failure counter reset.")) else set_err(out ~= "" and out or _("Failed to reset failure counter.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_quality_clear") == "1" then
    local rc = helpers.run_watchdog_command({ "quality-clear" })
    if rc == 0 then set_err(nil); set_info(_("The ratings were cleared.")) else set_info(nil); set_err(_("Failed to clear the ratings.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_prefer") or http.formvalue("_wd_unprefer") then
    local hash = http.formvalue("_wd_unprefer") and "" or trim(http.formvalue("_wd_prefer"))
    local known = hash == ""
    if #hash == 32 and require("tproxy_manager.watchdog_quality").setting("preferred", hash) then
      for __, entry in ipairs((helpers.parse_links_file(links_path))) do known = known or entry.hash == hash end
    end
    if not known then
      set_info(nil); set_err(_("The link is no longer in the list."))
    elseif not utils.uci_stage(uci, PKG, "main", "watchdog_quality_preferred", hash ~= "" and hash or nil) or not uci:commit(PKG) then
      uci:revert(PKG)
      set_info(nil); set_err(_("Failed to save settings."))
    else
      set_err(nil); set_info(hash ~= "" and _("The preferred server is chosen.") or _("There is no preferred server now."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_test_rotate") == "1" then
    local rotate_mode = trim(http.formvalue("watchdog_selection_mode"))
    local env = {}
    if rotate_mode == "random" or rotate_mode == "ordered" or rotate_mode == "fastest" or rotate_mode == "stable" then
      env.WATCHDOG_SELECTION_MODE = rotate_mode
    end
    if helpers.watchdog_command_running("test-rotate") then
      set_info(nil)
      set_err(_("Rotation is already running."))
      helpers.redirect_watchdog()
      return m
    end
    -- With every server down this tries the whole list, far beyond the 60 s
    -- uhttpd gives a request.
    local rc, out = helpers.run_watchdog_command_waiting({ "test-rotate" }, env)
    if not rc then
      set_err(nil)
      set_info(_("Rotation is still running in the background: servers are being tried in turn. The result will appear in the Watchdog log and under Last result."))
    elseif rc == 0 then set_info(out ~= "" and out or _("Rotation completed.")) else set_err(out ~= "" and out or _("Rotation failed.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_watchdog_check_all") == "1" then
    -- Detached on purpose: the scan takes about two seconds per link, so with a
    -- realistic list it outlives uhttpd's 60 s CGI limit and the request died
    -- with "Bad Gateway" while the scan kept running invisibly. Each link's
    -- result is written to its own state file as it completes, which is what the
    -- table below reads; the header polls the overall progress.
    if helpers.watchdog_command_running("check-all") then
      set_info(nil)
      set_err(_("A full link check is already running."))
    elseif helpers.run_watchdog_command_detached({ "check-all" }) then
      set_err(nil)
      set_info(_("Full link check started in the background."))
      -- The page polls only while a check runs, so it must not open before the
      -- checker has announced itself.
      local before = scan_progress.read(fs.readfile).last_ts
      for __ = 1, 50 do
        local p = scan_progress.read(fs.readfile)
        if p.state == "running" or p.last_ts ~= before then break end
        require("nixio").nanosleep(0, 100000000)
      end
    else
      set_info(nil)
      set_err(_("Links check failed."))
    end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_apply") then
    local hash = trim(http.formvalue("_wd_apply"))
    local rc, out = helpers.run_watchdog_command({ "apply-link", hash })
    if rc == 0 then set_info(out ~= "" and out or (_("Link applied:").." " .. hash)) else set_err(out ~= "" and out or (_("Failed to apply link:").." " .. hash)) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_test") then
    local hash = trim(http.formvalue("_wd_test"))
    local rc, out = helpers.run_watchdog_command({ "test-link", hash })
    if rc == 0 then set_info(out ~= "" and out or (_("Link checked:").." " .. hash)) else set_err(out ~= "" and out or (_("Link check failed:").." " .. hash)) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_exclude") then
    local hash = trim(http.formvalue("_wd_exclude"))
    local rc, out = run_subscription_command({ "exclude-link", hash })
    if rc == 0 then set_info(_("Link excluded from subscriptions.")) else set_err(out ~= "" and messages.subscription(out, _) or _("Failed to exclude link from subscriptions.")) end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_include") then
    local hash = trim(http.formvalue("_wd_include"))
    local rc, out = run_subscription_command({ "include-link", hash })
    if rc == 0 then set_info(_("Link returned to rotation.")) else set_err(out ~= "" and messages.subscription(out, _) or _("Failed to return link to rotation.")) end
    helpers.redirect_watchdog()
    return m
  end

  local STALE_LIST = _("The link list has changed since this page was opened. Nothing was changed: check the list and repeat.")

  if http.formvalue("_wd_edit_start") then
    -- Opened only for the line that the page shows: the same revision and the same place.
    local place, rev = trim(http.formvalue("_wd_edit_start")), trim(http.formvalue("wl_rev"))
    local __, now_rev = helpers.parse_links_file(links_path)
    if rev == "" or rev ~= now_rev then
      set_info(nil); set_err(STALE_LIST)
      helpers.redirect_watchdog()
    else
      helpers.redirect_watchdog("wd_edit_hash=" .. http.urlencode(place) .. "&wd_edit_rev=" .. rev)
    end
    return m
  end

  if http.formvalue("_wd_edit_cancel") == "1" then
    -- Drop any banner from the previous action: a cancel that leaves the
    -- earlier "saved" message on screen reads as if it had saved something.
    set_err(nil); set_info(nil)
    helpers.redirect_watchdog()
    return m
  end

  -- links_mutate: read-modify-write of the links file under the SAME lock the
  -- background sync uses, re-reading inside it. Reading at render time and
  -- writing later meant a sync-links that landed in between was silently
  -- overwritten by a stale copy of the list.
  --
  -- `rev` is the revision of the list the user looked at, nil when the action does not
  -- depend on it. Another one means that "the second copy" could be another line now, so
  -- nothing is written. `fn(doc)` changes the lines of the file and returns the success
  -- message and what to do once the file is written, or nil plus the message to show
  -- instead of writing. The write is atomic, so a failed one leaves the previous file
  -- untouched, and what is tied to a link is not touched before it.
  --
  -- Returns nil when the lock was busy, "ok", "stale" or "failed".
  local function links_mutate(rev, fn)
    local locked, done = with_subscription_lock(function()
      local doc, why = helpers.open_links(links_path)
      if not doc then
        set_info(nil); set_err(_("Failed to save settings.") .. " " .. tostring(why))
        return "failed"
      end
      if rev and (rev == "" or rev ~= doc.rev) then
        set_info(nil); set_err(STALE_LIST)
        return "stale"
      end
      local db = usable_db()
      if not db then return "failed" end
      helpers.mark_managed(doc, db)
      local ok_message, after = fn(doc)
      if not ok_message then
        set_info(nil); set_err(after or _("Failed to save settings."))
        return "failed"
      end
      -- `true` means the request was valid but changes nothing: writing the
      -- file unchanged and announcing a change would be a false success.
      if ok_message == true then return "ok" end
      local wrote, wwhy = write_with_db(subscriptions_path, db, helpers.record_managed(doc, db), function()
        return helpers.write_links(doc)
      end)
      report_links_write(wrote, wwhy, ok_message)
      if not wrote and wwhy ~= "permissions" then return "failed" end
      if after then after() end
      return "ok"
    end)
    return locked and done or nil
  end

  -- The line a button of the list or the row editor is about, or nil and the message.
  local function own_link(doc, place, missing)
    local i = helpers.find_place(doc.entries, place)
    if not i then return nil, missing end
    if doc.entries[i].managed then
      return nil, _("Subscription links cannot be edited directly. Exclude the link or edit the subscription.")
    end
    return i, doc.entries[i]
  end

  local function equal_left(doc, entry)
    for __, other in ipairs(doc.entries) do
      if other ~= entry and other.hash == entry.hash then return true end
    end
    return false
  end

  if http.formvalue("_wd_add") == "1" then
    local done = links_mutate(nil, function(doc)
      local parsed = helpers.parse_link_line(trim(http.formvalue("wd_add_link")))
      if not parsed then
        return nil, _("Added line must start with one of:") .. " " .. proxy_links.SCHEMES_TEXT
      end
      helpers.append_link(doc, parsed)
      return _("Link added.")
    end)
    if not done then return m end
    if done == "ok" then helpers.redirect_watchdog(); return m end
  end

  -- What the user typed into the row and what became of it: the row stays open after a
  -- refusal that leaves the line where it was, otherwise the text is shown apart.
  local row_draft
  if http.formvalue("_wd_edit_save") == "1" then
    local place, typed = trim(http.formvalue("wd_edit_hash")), trim(http.formvalue("wd_edit_link"))
    local rev = trim(http.formvalue("wd_edit_rev"))
    local done = links_mutate(rev, function(doc)
      local i, entry = own_link(doc, place, _("Editable link not found."))
      if not i then return nil, entry end
      local parsed = helpers.parse_link_line(typed)
      if not parsed then
        return nil, _("Link must start with one of:") .. " " .. proxy_links.SCHEMES_TEXT
      end
      if not helpers.replace_link(doc, i, parsed) then return nil, _("Editable link not found.") end
      return _("Link updated."), function()
        -- The strategy of the link stays with it, and with an equal link too.
        if parsed.hash ~= entry.hash then
          helpers.run_watchdog_command({ equal_left(doc, entry) and "dpi-copy" or "dpi-move", entry.hash, parsed.hash })
        end
      end
    end)
    if not done then return m end
    if done == "ok" then helpers.redirect_watchdog(); return m end
    row_draft = { place = place, rev = rev, text = typed }
  end

  if http.formvalue("_wd_delete") then
    local done = links_mutate(trim(http.formvalue("wl_rev")), function(doc)
      local i, entry = own_link(doc, trim(http.formvalue("_wd_delete")), _("Link to delete was not found."))
      if not i then return nil, entry end
      helpers.remove_link(doc, i)
      return _("Link deleted."), function()
        if not equal_left(doc, entry) then helpers.run_watchdog_command({ "dpi-forget-link", entry.hash }) end
      end
    end)
    if not done then return m end
    helpers.redirect_watchdog()
    return m
  end

  if http.formvalue("_wd_move_up") or http.formvalue("_wd_move_down") then
    local moved_to
    -- "One up" means a neighbour the user sees.
    local done = links_mutate(trim(http.formvalue("wl_rev")), function(doc)
      local entries = doc.entries
      local i = helpers.find_place(entries, trim(http.formvalue("_wd_move_up") or http.formvalue("_wd_move_down")))
      if not i then return nil, _("Link to reorder was not found.") end
      local k = http.formvalue("_wd_move_up") and (i - 1) or (i + 1)
      if not entries[k] then
        -- Already at the end of the list: nothing to write, and reporting a
        -- reorder that did not happen would be a false success.
        return true
      end
      helpers.swap_links(doc, i, k)
      -- The page follows the link when it crosses the edge of the page.
      local entry = entries[i]
      local copy = entry.copy
      if entries[k].hash == entry.hash then copy = entries[k].copy end
      moved_to = entry.hash .. ":" .. copy
      return _("Link order updated.")
    end)
    if not done then return m end
    helpers.redirect_watchdog(done == "ok" and moved_to and "wl_focus=" .. moved_to)
    return m
  end

  local data = list.collect(getu)
  local status, sub_db, links, share_cfg = data.status, data.db, data.links, data.share_cfg
  local active_entry, active_detected_by, active_hash, active_text = data.active, data.active_by, data.active_hash, data.active_text
  local edit_place, edit_rev = trim(http.formvalue("wd_edit_hash")), trim(http.formvalue("wd_edit_rev"))
  local edit_entry = edit_place ~= "" and list.editable(data, edit_place, edit_rev) or nil
  local edit_sub_id = trim(http.formvalue("sub_edit_id"))
  local edit_sub = edit_sub_id ~= "" and find_subscription(sub_db, edit_sub_id) or nil
  local view_params = list.params(http.formvalue)
  if edit_entry then view_params.focus = helpers.link_place(edit_entry) end
  local view = list.view(data, view_params)
  if edit_entry and view.focus ~= edit_entry then
    -- A check has changed its state meanwhile: the open row must not vanish by a filter.
    view_params.state, view_params.query = "", ""
    view = list.view(data, view_params)
  end
  local share_enabled = getu("watchdog_share_enabled", "0") == "1"
  -- Defaults to token auth so a config predating this option renders (and then
  -- saves) the safe mode rather than the public one.
  local share_auth_mode = getu("watchdog_share_auth_mode", "token")
  if share_auth_mode ~= "public" then share_auth_mode = "token" end
  if share_auth_mode ~= "token" then share_auth_mode = "public" end
  local share_token = trim(getu("watchdog_share_token", ""))
  local share_export_entries = share.selected_entries(data.shareable, share_cfg)
  local active_subscriptions = {}

  if active_entry then
    local active_item = active_entry.managed and sub_db.links and sub_db.links[active_hash]
    if type(active_item) == "table" and type(active_item.sources) == "table" then
      for __, source in pairs(active_item.sources) do
        local key = tostring(source.type or "happ") .. ":" .. tostring(source.id or "")
        active_subscriptions[key] = true
      end
    end
    if active_detected_by == "config" then
      active_text = active_text .. " · config"
    elseif active_detected_by == "state" then
      active_text = active_text .. " · state"
    end
  end

  do
    local css = m:section(SimpleSection)
    local dv = css:option(DummyValue, "_watchdog_css")
    dv.rawhtml = true
    function dv.cfgvalue()
      return [[
<style>
.wd-grid{display:grid;grid-template-columns:minmax(200px,320px) 1fr;gap:var(--tpm-1) var(--tpm-3);align-items:center;max-width:var(--tpm-measure-wide)}
.wd-grid input[type="text"], .wd-grid input[type="number"], .wd-grid select{width:100%;min-width:0}
.wd-table{width:100%;border-collapse:collapse;table-layout:fixed}
.wd-table td{overflow-wrap:anywhere}
.wd-table th{overflow-wrap:normal;word-break:normal;hyphens:none}
.wd-table th,.wd-table td{border:1px solid var(--tpm-line);padding:.35rem;vertical-align:top}
.wd-table th{background:var(--tpm-surface);color:inherit}
/* State is carried by a stripe plus a tint composed from the theme's own colour,
   not by a fixed light fill: #ecfdf5 under the theme's text measured 1.75. */
.wd-table tr.wd-active-row td{background:var(--tpm-ok-tint)}
.wd-table tr.wd-active-row td:first-child{box-shadow:inset 3px 0 0 var(--tpm-ok)}
.wd-table tr.wd-excluded-row td{background:var(--tpm-neutral-tint);color:var(--tpm-muted)}
.wd-table tr.wd-excluded-row .wd-code{color:var(--tpm-muted)}
/* Not "actions": the theme paints that class as the button bar of a form. */
.wd-actions .cbi-button{margin:0 1px var(--tpm-1) 0;padding:0 .5rem;font-size:.92em}
.wd-country{white-space:nowrap}
.wd-flag{font-family:"Twemoji Mozilla","Apple Color Emoji","Segoe UI Emoji","Noto Color Emoji",sans-serif;margin-right:.3em}
.wd-table .tpm-num{font-variant-numeric:tabular-nums}
/* The link list scrolls inside its own pane, like the connection journal. */
.wd-buttons{display:flex;flex-wrap:wrap;gap:var(--tpm-1)}
.wd-buttons .cbi-button{margin:0}
.wd-pane{max-height:min(60vh,36rem);overflow:auto;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;border:1px solid var(--tpm-line);border-radius:.4rem}
.wd-pane:focus-visible{outline:2px solid currentColor;outline-offset:1px}
.wd-pane .wd-table{border-collapse:separate;border-spacing:0;margin:0}
.wd-pane .wd-table th,.wd-pane .wd-table td{border:0;border-bottom:1px solid var(--tpm-line)}
.wd-pane thead th{position:sticky;top:0;z-index:1}
.wd-sort{margin:0 0 var(--tpm-2);color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.wd-sort select{width:auto}
.wd-sort input[type=search]{width:14rem;max-width:100%}
.wd-pager{display:flex;flex-wrap:wrap;gap:var(--tpm-1);align-items:center;margin-top:var(--tpm-2)}
.wd-pager > .tpm-num{color:var(--tpm-muted);font-size:var(--tpm-fs-meta);margin-right:var(--tpm-2)}
.wd-pager [aria-disabled]{opacity:.55;cursor:default}
.wd-pager [aria-current]{opacity:1;font-weight:700}
#wd-links-view[aria-busy=true]{opacity:.6}
.wd-add{display:flex;flex-wrap:wrap;gap:var(--tpm-1) var(--tpm-2);align-items:center;margin-top:var(--tpm-2)}
.wd-add input{flex:1 1 16rem;min-width:0;max-width:40rem}
.wd-add span{color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.wd-line{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 var(--tpm-2)}
.wd-table .wd-summary{gap:0 var(--tpm-2);margin:0}
.wd-summary > span,.wd-table .lbl{white-space:nowrap}
.wd-table .wd-summary .n{font-size:1em}
@media (min-width:761px){.wd-wide{min-width:58rem}}
@media (max-width:760px){.wd-pane{padding:var(--tpm-1)}}
.wd-code{font-family:var(--tpm-mono);font-size:var(--tpm-fs-code)}
/* Status cell: short parts, each unbreakable inside itself; wrapping happens only
   between them. */
.wd-status{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 .35rem}
.wd-speed{
  color:var(--tpm-muted);font-size:var(--tpm-fs-meta);
  white-space:nowrap;font-variant-numeric:tabular-nums;
}
.wd-cooldown{display:flex;flex-wrap:wrap;gap:0 .3rem;color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.wd-cooldown > span{white-space:nowrap}
.wd-when{white-space:normal}
.wd-when .d,.wd-when .t{display:block;white-space:nowrap;font-variant-numeric:tabular-nums}
.wd-when .t{color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.wd-details{margin-top:var(--tpm-3)}
.wd-details summary{cursor:pointer;font-weight:600}
.wd-textarea{width:100%;max-width:100%;box-sizing:border-box;font-family:var(--tpm-mono);font-size:var(--tpm-fs-code)}
.wd-active-badge{display:inline-block;padding:0 .32rem;line-height:1.5;border-radius:.3rem;background:var(--tpm-ok);color:var(--background-color-high,#fff);font-size:var(--tpm-fs-micro);font-weight:700}
.happ-decrypt-actions{margin-top:var(--tpm-3);display:flex;gap:var(--tpm-1);flex-wrap:wrap}
.wd-subblock{border:1px solid var(--tpm-line);border-radius:.45rem;padding:var(--tpm-3);margin:var(--tpm-3) 0}
.wd-subblock h4{margin-top:0}
/* the URL field must keep room to show the URL; min-width:0 lets flex shrink the
   input instead of collapsing it to 60px next to the copy button */
.wd-share-url{display:flex;gap:var(--tpm-1);flex-wrap:wrap}
.wd-share-url input{flex:1 1 16rem;min-width:0}
.wd-share-url button{flex:0 0 auto;min-width:2.4rem;padding-left:.45rem;padding-right:.45rem}
.wd-scan{display:flex;flex-wrap:wrap;gap:.2rem .9rem;align-items:center;margin-top:.4rem;font-variant-numeric:tabular-nums}
.wd-scan[hidden]{display:none}
.wd-scan progress{flex:0 1 14rem;height:.6rem;appearance:none;-webkit-appearance:none;border:0;border-radius:.3rem;overflow:hidden;background:var(--tpm-line)}
.wd-scan progress::-webkit-progress-bar{background:var(--tpm-line)}
.wd-scan progress::-webkit-progress-value{background:var(--tpm-ok)}
.wd-scan progress::-moz-progress-bar{background:var(--tpm-ok)}
.wd-scan .ok{color:var(--tpm-ok)}
.wd-scan .bad{color:var(--tpm-bad)}
.wd-scan .warn{color:var(--tpm-warn)}
/* summary above the link list: the numbers exist in the watchdog state already */
.wd-summary{display:flex;flex-wrap:wrap;gap:var(--tpm-1) var(--tpm-3);align-items:baseline;margin:0 0 var(--tpm-2)}
.wd-summary .n{font-family:var(--tpm-mono);font-variant-numeric:tabular-nums;font-weight:700;font-size:1.15em}
.wd-summary .lbl{color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.wd-summary .ok .n{color:var(--tpm-ok)}
.wd-summary .bad .n{color:var(--tpm-bad)}
.wd-summary .warn .n{color:var(--tpm-warn)}
/* Why a link was not measured, under its badge. Same treatment as the cooldown
   note: own line, wrapping allowed, so the narrow Status column cannot split a
   protocol name from the engine it is unsupported by. */
.wd-note{display:block;font-size:var(--tpm-fs-micro);color:var(--tpm-muted);line-height:1.25;margin-top:1px}
]] .. quality_view.CSS .. [[
</style>
]]
    end
  end

  do
    local ss = m:section(SimpleSection, _("Watchdog service status and controls"))
    service_block(ss, "tproxy-manager-watchdog", "Watchdog", "watchdog")
  end

  do
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_watchdog_runtime")
    dv.rawhtml = true
    function dv.cfgvalue()
      local running = status.RUNNING or "no"
      local failcount = status.FAILCOUNT or "0"
      local code = status.LAST_HTTP_CODE or "-"
      local st = status.LAST_STATUS or "-"
      local ts = status.LAST_TS_HUMAN or status.LAST_TS or "-"
      local scan = status.LAST_LINK_SCAN_HUMAN or "-"
      local scan_status = status.LAST_LINK_SCAN_STATUS or "-"
      local active = active_text
      local scan_alive_num = 0
      for __, entry in ipairs(links or {}) do
        if entry.state and entry.state.LAST_STATUS == "alive" then
          scan_alive_num = scan_alive_num + 1
        end
      end
      local scan_alive = tostring(scan_alive_num)
      local scan_total = tostring(#(links or {}))
      -- Filled in here and refreshed by the script while a check is running.
      local function progress_block()
        local p = scan_progress.read(fs.readfile)
        local html = scan_progress.html(p, _)
        local block = string.format("<div class='wd-scan' id='wd-scan'%s>%s</div>", html == "" and " hidden" or "", html)
        if p.state ~= "running" then return block end
        return block .. string.format([[
<div class="wd-scan" id="wd-scan-done" hidden><strong class="ok">%s</strong> <a href="%s">%s</a></div>
<script>
(function(){
  var box = document.getElementById('wd-scan');
  function poll(){
    if (document.hidden) { setTimeout(poll, 3000); return; }
    var x = new XMLHttpRequest();
    x.open('GET', '%s?_=' + Date.now(), true);
    x.timeout = 10000;
    x.onloadend = function(){
      var next = null;
      try { if (x.status === 200) next = JSON.parse(x.responseText); } catch (e) {}
      if (!next) { if (x.status !== 403) setTimeout(poll, 3000); return; }
      box.innerHTML = next.html;
      box.hidden = !next.html;
      if (next.active) { setTimeout(poll, 3000); return; }
      document.getElementById('wd-scan-last').textContent = next.last;
      document.getElementById('wd-scan-result').textContent = next.result;
      document.getElementById('wd-scan-done').hidden = !!next.html;
    };
    x.send();
  }
  setTimeout(poll, 1000);
})();
</script>]],
          pcdata(_("Full link check completed.")),
          pcdata(require("luci.dispatcher").build_url("admin", "network", "tproxy_manager") .. "?tab=watchdog"),
          pcdata(_("Refresh the list")),
          require("luci.dispatcher").build_url("admin", "network", "tproxy_manager_scan"))
      end
      local mode_note = ""
      if status.SUBSCRIPTIONS_ONLY == "1" then
        mode_note = "<div style='margin-top:.4rem'><em>" ..
          pcdata(_("Subscriptions-only mode: the current connection is not checked or switched automatically.")) .. "</em></div>"
      end
      return string.format([[
<div class="box" style="max-width:var(--tpm-measure-wide)">
  <div class="inline-row" style="gap:.2rem .9rem">
    <span title="RUNNING"><strong>%s:</strong> %s</span>
    <span title="FAILCOUNT"><strong>%s:</strong> %s</span>
    <span title="LAST_HTTP_CODE"><strong>%s:</strong> %s</span>
    <span title="LAST_STATUS=%s"><strong>%s:</strong> %s</span>
    <span title="LAST_TS"><strong>%s:</strong> %s</span>
    <span title="LAST_LINK_SCAN"><strong>%s:</strong> <span id="wd-scan-last">%s</span></span>
    <span title="SCAN_RESULT"><strong>%s:</strong> <span id="wd-scan-result">%s (%s/%s)</span></span>
    <span title="ACTIVE"><strong>%s:</strong> %s</span>
  </div>
  %s
  %s
  %s
  <div class="wd-buttons" style="margin-top:.5rem">
    <button class="cbi-button cbi-button-apply" name="_watchdog_once" value="1">%s</button>
    <button class="cbi-button cbi-button-action" name="_watchdog_check_all" value="1">%s</button>
    <button class="cbi-button cbi-button-action" name="_watchdog_test_rotate" value="1">%s</button>
    <button class="cbi-button cbi-button-remove" name="_watchdog_reset" value="1">%s</button>
  </div>
</div>]],
        pcdata(_("Running")), pcdata(running == "yes" and _("yes") or _("no")),
        pcdata(_("Failures in a row")), pcdata(failcount),
        pcdata(_("HTTP code")), pcdata(code),
        pcdata(st), pcdata(_("Last result")), pcdata(scan_progress.status_text(st, _)),
        pcdata(_("Checked at")), pcdata(ts),
        pcdata(_("Last full link check")), pcdata(scan),
        pcdata(_("Links working")), pcdata(scan_progress.status_text(scan_status, _)), pcdata(scan_alive), pcdata(scan_total),
        pcdata(_("Active link")), pcdata(active), progress_block(), mode_note,
        data.quality and quality_view.status(data.quality.overview, function(hash) return list.name(data, hash) or hash:sub(1, 8) end, _, pcdata) or "",
        pcdata(_("Check now")),
        pcdata(_("Check all links")),
        pcdata(_("Force rotation")),
        pcdata(_("Reset counter")))
    end
  end

  do
    local sec = m:section(SimpleSection, _("Subscriptions"))
    local dv = sec:option(DummyValue, "_watchdog_subscriptions")
    dv.rawhtml = true
    function dv.cfgvalue()
      local rows = {}
      local capture_enabled = getu("watchdog_happ_capture_enabled", "0") == "1"
      local capture_token = getu("watchdog_happ_capture_token", "")
      local capture_until = tonumber(getu("watchdog_happ_capture_until", "0")) or 0
      local capture_port = getu("watchdog_happ_capture_port", "18088")
      -- Only tells whether the capture server is up, so not asked while it is off.
      local cap_rc, cap_out = 1, ""
      if capture_enabled then cap_rc, cap_out = run_subscription_command({ "capture-status" }) end
      local cap_status = cap_rc == 0 and helpers.parse_kv_text(cap_out) or {}
      local capture_running = cap_status.CAPTURE_RUNNING == "1"
      if cap_status.CAPTURE_TOKEN and cap_status.CAPTURE_TOKEN ~= "" then capture_token = cap_status.CAPTURE_TOKEN end
      if cap_status.CAPTURE_PORT and cap_status.CAPTURE_PORT ~= "" then capture_port = cap_status.CAPTURE_PORT end
      if cap_status.CAPTURE_LOG and cap_status.CAPTURE_LOG ~= "" then capture_log = cap_status.CAPTURE_LOG end
      if cap_status.CAPTURE_UNTIL and cap_status.CAPTURE_UNTIL ~= "" then capture_until = tonumber(cap_status.CAPTURE_UNTIL) or capture_until end
      local capture_active = capture_enabled and capture_running and capture_token ~= "" and os.time() <= capture_until
      local capture_link = capture_active and capture_url(capture_token, capture_port) or ""
      local ttl = getu("watchdog_happ_capture_ttl", "600")
      local until_text = capture_until > 0 and os.date("%Y-%m-%d %H:%M:%S", capture_until) or "-"
      local form_sub = edit_sub or {
        type = "happ",
        enabled = true,
        timeout = 30,
        refresh_interval = 10800,
        headers = default_happ_headers(capture_defaults),
      }
      if capture_defaults then
        form_sub.headers = default_happ_headers(capture_defaults)
      else
        form_sub.headers = type(form_sub.headers) == "table" and form_sub.headers or default_happ_headers()
      end
      local h = form_sub.headers
      local form_title = edit_sub and (_("Edit subscription #") .. tostring(edit_sub.id)) or _("New subscription")
      local happ_open = (show_capture_details or capture_defaults or capture_active or happ_decrypt_open) and " open" or ""

      rows[#rows + 1] = "<div class='box'>"
      rows[#rows + 1] = "<details class='wd-details'" .. happ_open .. "><summary>Happ</summary>"
      rows[#rows + 1] = "<div class='wd-subblock'><h4>Happ capture</h4>"
      rows[#rows + 1] = "<div style='color:var(--tpm-muted);margin-bottom:.5rem'>" .. _("Click Start capture, copy the link and open it from the phone in the app/browser that performs the subscription request. The router will save headers and body of the last request, then they can be used to fill the Happ subscription form.") .. "</div>"
      rows[#rows + 1] = string.format([[
<div class="wd-grid">
  <label>%s</label><div>%s, %s: %s</div>
  <label>%s</label><input type="number" min="1" name="happ_capture_start_ttl" value="%s">
  <label>%s</label><input type="number" min="1" max="65535" name="happ_capture_start_port" value="%s">
  <label>%s</label><input type="text" name="happ_capture_start_log" value="%s">
  <label>%s</label>
  <div class="wd-share-url">
    <input id="happ_capture_url" type="text" readonly value="%s" onclick="this.select()">
    <button type="button" class="cbi-button cbi-button-action" title="%s" onclick="var e=document.getElementById('happ_capture_url');e.select();if(navigator.clipboard){navigator.clipboard.writeText(e.value);}else{document.execCommand('copy');}">📋</button>
  </div>
</div>
<div style="margin-top:.6rem">
  <button class="cbi-button cbi-button-apply" name="_sub_start_capture" value="1">%s</button>
  <button class="cbi-button cbi-button-remove" name="_sub_stop_capture" value="1">%s</button>
  <button class="cbi-button cbi-button-action" name="_sub_show_capture" value="1">%s</button>
  <button class="cbi-button cbi-button-action" name="_sub_fill_happ_capture" value="1">%s</button>
</div>]],
        pcdata(_("Status")),
        capture_active and "<span class='svc-badge ok'>" .. _("enabled") .. "</span>" or "<span class='svc-badge'>" .. _("disabled") .. "</span>",
        pcdata(_("valid until")),
        pcdata(until_text),
        pcdata(_("TTL, sec")),
        pcdata(ttl),
        pcdata(_("Capture service port")),
        pcdata(capture_port),
        pcdata(_("Capture log")),
        pcdata(capture_log),
        pcdata(_("Phone link")),
        pcdata(capture_link),
        pcdata(_("Copy")),
        pcdata(_("Start capture")),
        pcdata(_("Stop capture")),
        pcdata(_("Show last request")),
        pcdata(_("Fill Happ form from the last request")))

      if show_capture_details then
        local last_request = read_file(capture_log)
        if last_request ~= "" then
          rows[#rows + 1] = "<details class='wd-details' open><summary>" .. _("Last capture request") .. "</summary><pre style='white-space:pre-wrap;max-height:18rem;overflow:auto;margin-top:.5rem'>" .. pcdata(last_request) .. "</pre></details>"
        else
          rows[#rows + 1] = "<div style='margin-top:.5rem;color:var(--tpm-muted)'>" .. _("No capture request has been saved yet.") .. "</div>"
        end
      end
      rows[#rows + 1] = "</div>"

      rows[#rows + 1] = string.format([[
<div class="wd-subblock">
  <h4>Happ decrypt</h4>
  <div style="color:var(--tpm-muted);margin-bottom:.5rem">
    %s
    %s
  </div>
  <label style="display:block;font-weight:600;margin-bottom:.25rem">Happ link(s)</label>
  <textarea name="happ_decrypt_input" class="wd-textarea" rows="5" spellcheck="false" placeholder="happ://crypt/...&#10;happ://crypt5/...">%s</textarea>
  <div class="happ-decrypt-actions">
    <button class="cbi-button cbi-button-apply" name="_happ_decrypt_run" value="1">%s</button>
    <button class="cbi-button cbi-button-reset" name="_happ_decrypt_clear" value="1">%s</button>
  </div>
  <label style="display:block;font-weight:600;margin:.65rem 0 .25rem">%s</label>
  <textarea class="wd-textarea" rows="6" spellcheck="false" readonly>%s</textarea>
</div>
</details>]],
        pcdata(_("Decrypts happ://crypt/, crypt2, crypt3, crypt4 and crypt5 through the shared server-side mechanism.")),
        pcdata(_("The result is only displayed and is not added to the link list or subscriptions.")),
        pcdata(happ_decrypt_input),
        pcdata(_("Decrypt")),
        pcdata(_("Clear")),
        pcdata(_("Result")),
        pcdata(happ_decrypt_output))

      rows[#rows + 1] = "<h4>" .. _("Subscription list") .. "</h4>"
      rows[#rows + 1] = "<div class='tpm-tablewrap'><table class='wd-table wd-wide tpm-cards'><thead><tr><th style='width:4rem'>" .. _("Type") .. "</th><th style='width:2.6rem'>ID</th><th style='width:15%'>" .. _("Name") .. "</th><th>URL</th><th style='width:5.8rem'>" .. _("Enabled") .. "</th><th style='width:6rem'>" .. _("Timer") .. "</th><th style='width:25%'>" .. _("Status") .. "</th><th style='width:10.8rem'>" .. _("Action") .. "</th></tr></thead><tbody>"
      if data.db_problem then
        rows[#rows + 1] = "<tr><td colspan='8'><div class='msg err'>" .. pcdata(data.db_problem) .. "</div></td></tr>"
      elseif #sub_db.subscriptions == 0 then
        rows[#rows + 1] = "<tr><td colspan='8' style='color:var(--tpm-muted)'>" .. _("No subscriptions configured") .. "</td></tr>"
      end
      local sub_counts = helpers.subscription_counts(links, sub_db)
      for __, sub in ipairs(sub_db.subscriptions) do
        local st = sub.last_status or "never"
        local st_html = st == "ok" and "<span class='svc-badge ok'>OK</span>" or (st == "error" and "<span class='svc-badge err'>" .. pcdata(_("Error")) .. "</span>" or "<span class='svc-badge'>" .. pcdata(_("not updated yet")) .. "</span>")
        local is_active_sub = active_subscriptions[subscription_source_key(sub)] == true
        local row_class = is_active_sub and " class='wd-active-row'" or ""
        if is_active_sub then
          st_html = st_html .. " <span class='wd-active-badge'>" .. pcdata(_("ACTIVE")) .. "</span>"
        end
        local detail = sub.last_error and sub.last_error ~= "" and ("<div style='color:var(--tpm-bad)'>" .. pcdata(messages.subscription(sub.last_error, _)) .. "</div>") or ""
        rows[#rows + 1] = string.format([[
<tr%s>
  <td data-th="]] .. pcdata(_("Type")) .. [[">%s</td>
  <td data-th="ID" class="tpm-num">%s</td>
  <td data-th="]] .. pcdata(_("Name")) .. [[">%s</td>
  <td data-th="URL" class="wd-code" title="%s"><span class="wd-clamp">%s</span></td>
  <td data-th="]] .. pcdata(_("Enabled")) .. [[">%s</td>
  <td data-th="]] .. pcdata(_("Timer")) .. [[" class="tpm-num">%s</td>
  <td data-th="]] .. pcdata(_("Status")) .. [["><div class="wd-line">%s<span class="wd-speed">%s %s</span><span class="wd-speed">%s</span></div><div class="wd-summary">%s</div>%s</td>
  <td class="wd-actions">
    <button class="cbi-button cbi-button-action" name="_sub_fetch" value="%s">%s</button>
    <button class="cbi-button cbi-button-action" name="_sub_edit_start" value="%s">%s</button>
    <button class="cbi-button cbi-button-remove" name="_sub_delete" value="%s" onclick="return confirm('%s')">%s</button>
  </td>
</tr>]],
          row_class,
          pcdata(sub.type or "happ"),
          pcdata(sub.id or ""),
          pcdata(sub.name ~= "" and sub.name or "—"),
          pcdata(sub.url or ""),
          pcdata(sub.url or ""),
          subscription_enabled(sub) and _("yes") or _("no"),
          pcdata(duration_text(sub.refresh_interval)),
          st_html,
          pcdata(_("links:")), pcdata(sub.last_count or "0"),
          pcdata(sub.last_update_human or ""),
          helpers.counts_html(sub_counts[subscription_source_key(sub)], pcdata),
          detail,
          pcdata(sub.id or ""), pcdata(_("Update")),
          pcdata(sub.id or ""), pcdata(_("Edit")),
          pcdata(sub.id or ""), pcdata(_("Delete subscription and its links?")), pcdata(_("Delete")))
      end
      rows[#rows + 1] = "</tbody></table></div>"
      rows[#rows + 1] = "<div style='margin-top:.5rem'><button class='cbi-button cbi-button-action' name='_sub_fetch_all' value='1'>" .. _("Update all subscriptions") .. "</button></div>"

      rows[#rows + 1] = string.format([[
<details class="wd-details" %s>
  <summary>%s</summary>
  <div class="box" style="margin-top:.5rem">
    <input type="hidden" name="sub_id" value="%s">
    <input type="hidden" name="sub_type" value="happ">
    <div class="wd-grid">
      <label>%s</label><div><span class="svc-badge ok">happ</span></div>
      <label>%s</label><input type="checkbox" name="sub_enabled" value="1" %s>
      <label>%s</label><input type="text" name="sub_name" value="%s">
      <label>%s</label><input type="text" name="sub_url" value="%s">
      <label>%s</label><input type="number" min="0" step="any" name="sub_refresh_hours" value="%s">
      <label>%s</label><input type="number" min="1" name="sub_timeout" value="%s">
    </div>
    <details class="wd-details" open>
      <summary>Happ headers</summary>
      <div class="wd-grid" style="margin-top:.5rem">
        <label>User-Agent</label><input type="text" name="sub_h_user_agent" value="%s">
        <label>X-Device-Os</label><input type="text" name="sub_h_device_os" value="%s">
        <label>X-Device-Locale</label><input type="text" name="sub_h_device_locale" value="%s">
        <label>X-Device-Model</label><input type="text" name="sub_h_device_model" value="%s">
        <label>X-Ver-Os</label><input type="text" name="sub_h_ver_os" value="%s">
        <label>Accept-Encoding</label><input type="text" name="sub_h_accept_encoding" value="%s">
        <label>Connection</label><input type="text" name="sub_h_connection" value="%s">
        <label>X-Hwid</label><input type="text" name="sub_h_hwid" value="%s">
        <label>X-Real-Ip</label><input type="text" name="sub_h_real_ip" value="%s">
        <label>X-Forwarded-For</label><input type="text" name="sub_h_forwarded_for" value="%s">
      </div>
      <div style="margin-top:.5rem;color:var(--tpm-muted)">%s</div>
      <textarea class="wd-textarea" name="sub_extra_headers" rows="4" spellcheck="false">%s</textarea>
    </details>
    <div style="margin-top:.6rem">
      <button class="cbi-button cbi-button-apply" name="_sub_save" value="1">%s</button>
      <button class="cbi-button cbi-button-reset" name="_sub_edit_cancel" value="1">%s</button>
    </div>
    <div style="margin-top:.5rem;color:var(--tpm-muted)">%s</div>
  </div>
</details>]],
        (edit_sub or capture_defaults) and "open" or "",
        pcdata(form_title),
        pcdata(form_sub.id or ""),
        pcdata(_("Type")),
        pcdata(_("Enabled")),
        subscription_enabled(form_sub) and "checked" or "",
        pcdata(_("Name")),
        pcdata(form_sub.name or ""),
        pcdata(_("URL or Happ link")),
        pcdata(form_sub.url or ""),
        pcdata(_("Refresh timer, hours")),
        pcdata(hours_from_seconds(form_sub.refresh_interval or 10800)),
        pcdata(_("Request timeout, sec")),
        pcdata(form_sub.timeout or "30"),
        pcdata(h["User-Agent"] or ""),
        pcdata(h["X-Device-Os"] or ""),
        pcdata(h["X-Device-Locale"] or ""),
        pcdata(h["X-Device-Model"] or ""),
        pcdata(h["X-Ver-Os"] or ""),
        pcdata(h["Accept-Encoding"] or ""),
        pcdata(h["Connection"] or ""),
        pcdata(h["X-Hwid"] or ""),
        pcdata(h["X-Real-Ip"] or ""),
        pcdata(h["X-Forwarded-For"] or ""),
        pcdata(_("Additional headers: one Name: value pair per line.")),
        pcdata(form_sub.extra_headers or ""),
        pcdata(_("Save subscription")),
        pcdata(_("Cancel")),
        pcdata(_("For Happ, you can specify a regular https:// URL or an encrypted happ://crypt* link. Raw, base64 and JSON responses of Happ subscriptions are parsed automatically.")))

      rows[#rows + 1] = "</div>"
      return table.concat(rows, "\n")
    end
  end

  do
    local sec = m:section(SimpleSection, _("Proxy link list"))
    local dv = sec:option(DummyValue, "_watchdog_links")
    dv.rawhtml = true
    function dv.cfgvalue()
      local rows = { "<div class='box'>", list.toolbar(view_params, data) }
      local base = disp.build_url("admin", "network", "tproxy_manager") .. "?tab=watchdog&"
      local function add(html) rows[#rows + 1] = html end
      add(string.format("<div id='wd-links-view' data-url='%s' data-failed='%s'>", pcdata(disp.build_url("admin", "network", "tproxy_manager_links")),
        pcdata(_("Failed to load the list. Try again."))))
      add(list.html(data, view_params, view, function(q) return base .. q .. "#wd-links-bar" end,
        edit_entry and { entry = edit_entry, text = row_draft and row_draft.text } or nil))
      add("</div>")
      if row_draft and not edit_entry then
        add('<div class="wd-add"><input type="text" id="wd-kept-link" readonly aria-label="' .. pcdata(_("The text that was not saved")) ..
          '" value="' .. pcdata(row_draft.text) .. '"><span>' .. pcdata(_("The text that was not saved")) .. "</span></div>")
      end
      add([[
<div class="wd-add">
  <input type="text" name="wd_add_link" aria-label="]] .. pcdata(_("New link file line")) .. [[" placeholder="vless://, hysteria2://, vmess://, trojan://, ss://...">
  <button class="cbi-button cbi-button-apply" name="_wd_add" value="1">]] .. pcdata(_("Add")) .. [[</button>
  <span>]] .. pcdata(_("Comment will be taken from the part after # inside the link")) .. [[</span>
</div>
<script>
// The list below the controls is one page of the whole list; the server filters, sorts
// and cuts it. Another page replaces only the list, so nothing typed elsewhere is lost.
(function(){
  var view = document.getElementById('wd-links-view'), bar = document.getElementById('wd-links-bar'),
      note = document.getElementById('wd-links-note'), form = view.closest('form'),
      sort = document.getElementById('wd-sort'), size = document.getElementById('wd-size'), q = document.getElementById('wd-q');
  var key = 'tpm.watchdog.links', st = {}, stay = false, run = null, timer = null;
  try { st = JSON.parse(sessionStorage.getItem(key)) || {}; sessionStorage.removeItem(key); } catch(e) {}
  function pane(){ return document.getElementById('wd-links-pane'); }

  // The order and the size of a page are remembered, as the order was before.
  function remember(){
    document.cookie = 'tpm_wd_view=' + sort.value + '.' + size.value + ';path=/cgi-bin/luci;max-age=31536000;SameSite=Strict';
  }

  // A flag next to the country code, only where the browser draws one. Windows shows
  // the two letters instead: twice as wide, and in the colour of the text.
  var flags = {};
  function has_flag(flag){
    try {
      var c = document.createElement('canvas'), x = c.getContext('2d', { willReadFrequently: true });
      c.width = 48; c.height = 24;
      x.font = '16px "Twemoji Mozilla","Apple Color Emoji","Segoe UI Emoji","Noto Color Emoji",sans-serif';
      x.textBaseline = 'top';
      if (x.measureText(flag).width > 1.6 * x.measureText(flag.slice(0, 2)).width) return false;
      var shots = ['#000', '#f00'].map(function(color){
        x.clearRect(0, 0, 48, 24); x.fillStyle = color; x.fillText(flag, 2, 2);
        return x.getImageData(0, 0, 48, 24).data;
      });
      var drawn = false;
      for (var i = 0; i < shots[0].length; i++) {
        if (Math.abs(shots[0][i] - shots[1][i]) > 40) return false;
        if (i % 4 === 3 && shots[0][i] > 40) drawn = true;
      }
      return drawn;
    } catch(e) { return false; }
  }
  function draw_flags(){
    view.querySelectorAll('.wd-country').forEach(function(el){
      var code = el.textContent;
      if (!(code in flags)) {
        var flag = code.replace(/[A-Z]/g, function(l){ return '\uD83C' + String.fromCharCode(0xDDA5 + l.charCodeAt(0)); });
        flags[code] = has_flag(flag) ? flag : '';
      }
      if (!flags[code]) return;
      var mark = document.createElement('span');
      mark.className = 'wd-flag'; mark.setAttribute('aria-hidden', 'true'); mark.textContent = flags[code];
      el.insertBefore(mark, el.firstChild);
    });
  }

  // Marks for sharing: `marks` holds those that differ from what is saved, on any page.
  var marks = {}, changes = document.createElement('input');
  changes.type = 'hidden'; changes.name = 'share_changes'; form.appendChild(changes);
  function boxes(){ return view.querySelectorAll('.wd-share-checkbox'); }
  function show_marks(){
    var mode = document.getElementById('share_selection_mode');
    if (!mode) return;
    var chosen = mode.value === 'selected', page = document.getElementById('wd-share-page');
    boxes().forEach(function(b){
      var blocked = b.dataset.shareBlocked === '1';
      b.disabled = !chosen || blocked;
      b.checked = !chosen ? !blocked : b.value in marks ? marks[b.value] : b.dataset.shareSelected === '1';
    });
    page.value = chosen ? page.dataset.all : '';
  }
  window.__wd_share = show_marks;
  view.addEventListener('change', function(e){
    var b = e.target;
    if (!b.classList || !b.classList.contains('wd-share-checkbox')) return;
    if (b.checked === (b.dataset.shareSelected === '1')) delete marks[b.value]; else marks[b.value] = b.checked;
    boxes().forEach(function(o){ if (o.value === b.value) o.checked = b.checked; });
  });
  form.addEventListener('submit', function(){
    changes.value = Object.keys(marks).map(function(h){ return (marks[h] ? '+' : '-') + h; }).join(',');
  });

  function show_focus(){
    var row = view.querySelector('tr[data-focus]'), p = pane();
    if (row) p.scrollTop += row.getBoundingClientRect().top - p.getBoundingClientRect().top - p.clientHeight / 2;
    return !!row;
  }
  function ready(){ draw_flags(); show_marks(); }

  // At most one request: a newer one drops the older, whose answer is never used.
  function load(query, then){
    var edit = view.querySelector('input[name="wd_edit_link"]');
    if (edit && edit.value !== edit.defaultValue && window.__xray_guard && !window.__xray_guard()) return false;
    if (run) { run.onloadend = null; run.abort(); }
    var x = run = new XMLHttpRequest();
    view.setAttribute('aria-busy', 'true'); note.textContent = '';
    x.open('GET', view.dataset.url + '?' + query + '&_=' + Date.now(), true);
    x.timeout = 30000;
    x.onloadend = function(){
      run = null; view.removeAttribute('aria-busy');
      if (x.status !== 200 || x.responseText.indexOf('wd-links-pane') < 0) { note.textContent = view.dataset.failed; return; }
      view.innerHTML = x.responseText;
      ready();
      if (then) then();
    };
    x.send();
    return true;
  }
  function fields(){
    return ['wl_sort', 'wl_size', 'wl_state', 'wl_q'].map(function(n){
      return n + '=' + encodeURIComponent(bar.querySelector('[name="' + n + '"]').value);
    }).join('&');
  }
  view.addEventListener('click', function(e){
    var a = e.target.closest && e.target.closest('.wd-pager a, .wd-jump');
    if (a && !e.ctrlKey && !e.metaKey && !e.shiftKey && e.button === 0) {
      var jump = a.classList.contains('wd-jump'), query = a.getAttribute('href').replace(/^[^?]*\?/, '').replace(/#.*$/, '');
      if (query.indexOf('wl_sort=') < 0) query += '&wl_sort=' + sort.value;
      if (query.indexOf('wl_size=') < 0) query += '&wl_size=' + size.value;
      e.preventDefault();
      load(query, function(){
        if (jump) { q.value = ''; bar.querySelector('[name="wl_state"]').value = ''; show_focus(); }
        pane().focus({ preventScroll: true });
      });
      return;
    }
    var b = e.target.closest && e.target.closest('button');
    stay = !!b && /^_wd_(move|edit)_/.test(b.name);
  });
  bar.addEventListener('change', function(e){
    if (e.target === q) return;
    remember(); load(fields());
  });
  q.addEventListener('input', function(){
    clearTimeout(timer);
    timer = setTimeout(function(){ load(fields()); }, 350);
  });
  // Enter in the search must not press the first button of the page.
  q.addEventListener('keydown', function(e){ if (e.key === 'Enter') { e.preventDefault(); clearTimeout(timer); load(fields()); } });

  // Every other button reloads the page: put the list back where it was. The page itself
  // is put back only after buttons whose result is seen in the list; the others report
  // at the top.
  ready();
  var old = null;
  try { old = localStorage.getItem('tpm.watchdog.sort'); localStorage.removeItem('tpm.watchdog.sort'); } catch(e) {}
  if (old === 'country' && !sort.value) { sort.value = old; remember(); load(fields()); }
  if (st.top) pane().scrollTop = st.top;
  var moved = view.querySelector('tr[data-focus]');
  if (moved && (!st.top || st.at !== view.querySelector('[name="wl_page"]').value)) show_focus();
  if (typeof st.page === 'number') setTimeout(function(){ window.scrollTo(0, st.page); }, 0);
  window.addEventListener('pagehide', function(){
    var next = { top: pane().scrollTop, at: view.querySelector('[name="wl_page"]').value };
    if (stay) next.page = window.scrollY;
    try { sessionStorage.setItem(key, JSON.stringify(next)); } catch(e) {}
  });

  // The editor of the file: loaded on opening, and not sent while it is closed.
  document.addEventListener('DOMContentLoaded', function(){
    show_marks();
    var ed = document.getElementById('wd-links-editor'), text = ed.querySelector('textarea'),
        rev = ed.querySelector('[name="watchdog_links_rev"]'), say = ed.querySelector('[role=status]'), busy = false;
    function able(on){ ed.querySelectorAll('input,textarea,button').forEach(function(el){ el.disabled = !on; }); }
    ed.addEventListener('toggle', function(){
      if (rev.value) { able(ed.open); return; }
      if (!ed.open || busy) return;
      busy = true; say.textContent = ed.dataset.loading;
      var x = new XMLHttpRequest();
      x.open('GET', ed.dataset.url + '&_=' + Date.now(), true);
      x.timeout = 30000;
      x.onloadend = function(){
        var r = null; busy = false;
        try { if (x.status === 200) r = JSON.parse(x.responseText); } catch (e) {}
        if (!r || !r.rev) { say.textContent = ed.dataset.failed; return; }
        say.textContent = ''; text.value = r.text; rev.value = r.rev; able(ed.open);
      };
      x.send();
    });
  });
})();
</script>]])
      if data.dpi_enabled then add(dpi_view.window(_, pcdata)) end
      if data.quality then add(quality_view.window(_, pcdata)) end

      -- The text of the file comes when the editor is opened. After a refused save, and
      -- without scripts, it is a part of the page.
      local draft = editor_draft
      if not draft and http.formvalue("wl_editor") == "1" then
        local e, why = list.editor_text(links_path)
        draft = e and { path = links_path, text = e.text, rev = e.rev } or { failed = tostring(why) }
      end
      local open = draft and draft.text
      add(string.format("<details class='wd-details' id='wd-links-editor'%s data-url='%s' data-loading='%s' data-failed='%s'><summary>%s</summary><div class='box editor-wrap editor-wide' style='margin-top:.5rem'>",
        draft and " open" or "", pcdata(disp.build_url("admin", "network", "tproxy_manager_links") .. "?editor=1"),
        pcdata(_("Loading…")), pcdata(_("Failed to load LINKS_FILE. Close and open the editor to try again.")), pcdata(_("LINKS_FILE editor"))))
      local off = open and "" or " disabled"
      add(string.format("<div class='wd-grid'><label>LINKS_FILE</label><input type='text' name='watchdog_links_file' value='%s'%s></div>", pcdata(open and draft.path or links_path), off))
      add("<div style='margin:.5rem 0;color:var(--tpm-muted)'>" .. _("For bulk paste: one proxy link per line. Empty lines and lines starting with # are allowed.") .. "</div>")
      add(string.format("<div role='status' class='wd-editor-note'>%s</div><noscript><a href='%swl_editor=1#wd-links-editor'>%s</a></noscript>",
        pcdata(draft and draft.failed or ""), pcdata(base), pcdata(_("Load the file"))))
      add(string.format("<input type='hidden' name='watchdog_links_rev' value='%s'%s>", pcdata(open and draft.rev or ""), off))
      add(string.format("<textarea class='wd-textarea' name='watchdog_links_text' rows='12' spellcheck='false'%s>\n%s</textarea>", off, pcdata(open or "")))
      add("<div style='margin-top:.5rem'><button class='cbi-button cbi-button-apply' name='_watchdog_save_links_text' value='1'" .. off .. ">" .. _("Save LINKS_FILE") .. "</button></div>")
      add("</div></details></div>")
      return table.concat(rows, "\n")
    end
  end

  do
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_watchdog_share")
    dv.rawhtml = true
    function dv.cfgvalue()
      local rows = {}
      local mode = share_cfg.selection_mode or "all"
      local plain_url, base64_url
      if share_auth_mode == "token" and share_token ~= "" then
        plain_url = public_luci_url("tproxy-manager", "subscription", "plain", share_token)
        base64_url = public_luci_url("tproxy-manager", "subscription", "base64", share_token)
      else
        plain_url = public_luci_url("tproxy-manager", "subscription", "plain")
        base64_url = public_luci_url("tproxy-manager", "subscription", "base64")
      end
      rows[#rows + 1] = "<details class='wd-details'><summary>" .. _("Shared router subscription") .. "</summary><div class='box' style='margin-top:.5rem'>"
      if share_auth_mode == "token" then
        if share_token == "" then
          rows[#rows + 1] = "<div style='color:var(--tpm-warn);margin-bottom:.6rem'>" ..
            _("Token mode is selected but no token has been generated yet - the URLs below will not work until you generate one.") .. "</div>"
        else
          rows[#rows + 1] = "<div style='color:var(--tpm-ok);margin-bottom:.6rem'>" ..
            _("These URLs only work with the current token. Rotating the token immediately invalidates any link shared before.") .. "</div>"
        end
      else
        rows[#rows + 1] = "<div style='color:var(--tpm-warn);margin-bottom:.6rem'>" ..
          _("These subscription URLs are public. Anyone who knows the URL can download the exported proxy list.") .. "</div>"
      end
      rows[#rows + 1] = string.format([[
<div class="wd-grid">
  <label>%s</label><input type="checkbox" name="watchdog_share_enabled" value="1" %s>
  <label>%s</label>
  <select name="watchdog_share_auth_mode">
    <option value="public"%s>%s</option>
    <option value="token"%s>%s</option>
  </select>
  <label>%s</label>
  <select id="share_selection_mode" name="share_selection_mode">
    <option value="all"%s>%s</option>
    <option value="selected"%s>%s</option>
  </select>
  <label>%s</label><input type="text" name="watchdog_share_file" value="%s">
  <label>%s</label><div>%s</div>
  <label>%s</label><div>%s</div>
</div>]],
        pcdata(_("Enable sharing")),
        share_enabled and "checked" or "",
        pcdata(_("Access")),
        share_auth_mode == "public" and " selected" or "",
        pcdata(_("Public (no token)")),
        share_auth_mode == "token" and " selected" or "",
        pcdata(_("Token required")),
        pcdata(_("Link selection")),
        mode == "all" and " selected" or "",
        pcdata(_("All links")),
        mode == "selected" and " selected" or "",
        pcdata(_("Selected links")),
        pcdata(_("Shared subscription file")),
        pcdata(share_file),
        pcdata(_("Available links")),
        pcdata(tostring(#data.shareable)),
        pcdata(_("Exported links")),
        pcdata(tostring(#share_export_entries)))

      if share_auth_mode == "token" then
        rows[#rows + 1] = string.format([[
<div class="wd-grid" style="margin-top:.4rem">
  <label>%s</label><div class="wd-share-url"><input type="text" readonly value="%s" onclick="this.select()">
  <button type="submit" class="cbi-button cbi-button-action" name="_share_rotate_token" value="1" onclick="return confirm('%s')">%s</button></div>
</div>]],
          pcdata(_("Current token")),
          pcdata(share_token ~= "" and share_token or _("(not generated yet)")),
          pcdata(_("Rotate the token? Any link shared before this stops working immediately.")),
          pcdata(_("Generate / rotate token")))
      end

      rows[#rows + 1] = string.format([[
<div class="tpm-tablewrap"><table class="wd-table tpm-cards" style="margin-top:var(--tpm-3)">
  <thead><tr><th style="width:16%%">%s</th><th style="width:84%%">URL</th></tr></thead>
  <tbody>
    <tr>
      <td>plain</td>
      <td><div class="wd-share-url"><input id="share_url_plain" type="text" readonly value="%s" onclick="this.select()"><button type="button" class="cbi-button cbi-button-action" title="%s" onclick="var e=document.getElementById('share_url_plain');e.select();if(navigator.clipboard){navigator.clipboard.writeText(e.value);}else{document.execCommand('copy');}">📋</button></div></td>
    </tr>
    <tr>
      <td>base64</td>
      <td><div class="wd-share-url"><input id="share_url_base64" type="text" readonly value="%s" onclick="this.select()"><button type="button" class="cbi-button cbi-button-action" title="%s" onclick="var e=document.getElementById('share_url_base64');e.select();if(navigator.clipboard){navigator.clipboard.writeText(e.value);}else{document.execCommand('copy');}">📋</button></div></td>
    </tr>
  </tbody>
</table></div>
<div style="margin-top:.5rem;color:var(--tpm-muted)">%s</div>]],
        pcdata(_("Format")),
        pcdata(plain_url),
        pcdata(_("Copy")),
        pcdata(base64_url),
        pcdata(_("Copy")),
        pcdata(_("Recommended format: base64 for v2RayTun, Shadowrocket, v2Box and V2rayNG; plain for Happ and clients that accept raw proxy lists.")))

      rows[#rows + 1] = "<div style='margin-top:.6rem'><button class='cbi-button cbi-button-apply' name='_share_save' value='1'>" .. _("Save sharing settings") .. "</button></div>"
      rows[#rows + 1] = [[
<script>
(function(){
  var mode = document.getElementById('share_selection_mode');
  if (mode) mode.addEventListener('change', function(){ if (window.__wd_share) window.__wd_share(); });
})();
</script>]]
      rows[#rows + 1] = "</div></details>"
      return table.concat(rows, "\n")
    end
  end

  do
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_watchdog_settings")
    dv.rawhtml = true
    function dv.cfgvalue()
      local country_hint = pcdata(_("Links that answer on every address go first, among them those of the same country. The country is set by the link applied by hand."))
      local check_url_hint = pcdata(_("One or several addresses separated by spaces. All answer: the link is used as usual. Some answer: low priority. None: the link is not used."))
      local subs_only_hint = pcdata(_("Subscriptions and background link checks keep running on schedule, but the current connection is not checked and is never switched automatically."))
      return string.format([[
<details class="wd-details">
  <summary>%s</summary>
  <div class="box" style="margin-top:.5rem">
    <div class="wd-grid">
      <label title="%s">%s</label><input type="checkbox" name="watchdog_subscriptions_only" value="1" title="%s" %s>
      <label title="%s">%s</label><input type="text" name="watchdog_check_url" title="%s" value="%s">
      <label>%s</label><input type="text" name="watchdog_proxy_url" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_interval" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_fail_threshold" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_connect_timeout" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_max_time" value="%s">
      <label>%s</label><input type="text" name="watchdog_outbound_file" value="%s">
      <label>%s</label><input type="text" name="watchdog_vless2json" value="%s">
      <label>%s</label><input type="text" name="watchdog_proxy2mihomo" value="%s">
      <label>%s</label><input type="text" name="watchdog_proxy2singbox" value="%s">
      <label>%s</label><input type="text" name="watchdog_service_path" value="%s">
      <label>%s</label><input type="text" value="restart" readonly>
      <label>%s</label><input type="text" name="watchdog_test_command" value="%s">
      <label>%s</label>
      <select name="watchdog_selection_mode">
        <option value="ordered"%s>%s</option>
        <option value="random"%s>%s</option>
        <option value="fastest"%s>%s</option>
        <option value="stable"%s>%s</option>
      </select>
      <label>%s</label><input type="checkbox" name="watchdog_country_check" value="1" %s>
      <label title="%s">%s</label><span><input type="checkbox" name="watchdog_prefer_country" value="1" title="%s" %s> %s</span>
      <label>%s</label><span><input type="checkbox" name="watchdog_dpi_enabled" value="1" %s> <small>%s</small>%s</span>
      <label>%s</label><input type="checkbox" name="watchdog_exclude_dead" value="1" %s>
      <label>%s</label><input type="number" min="0" name="watchdog_dead_cooldown_hours" value="%s">
      <label>%s</label><input type="number" min="0" max="59" name="watchdog_dead_cooldown_minutes" value="%s">
      <label>%s</label><input type="number" min="1" max="65535" name="watchdog_test_port" value="%s">
      <label>%s</label><input type="checkbox" name="watchdog_background_check_enabled" value="1" %s>
      <label>%s</label><input type="number" min="1" name="watchdog_background_check_interval" value="%s">
      <label>%s</label><input type="checkbox" name="watchdog_batch_check_enabled" value="1" %s>
      <label>%s</label><input type="number" min="1" max="65535" name="watchdog_batch_check_port_start" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_batch_check_batch_size" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_batch_check_concurrency" value="%s">
      <label>%s</label><input type="checkbox" name="watchdog_batch_check_fallback" value="1" %s>
      <label>%s</label><input type="text" name="watchdog_subscriptions_file" value="%s">
      <label>%s</label><input type="number" min="1" name="watchdog_happ_capture_ttl" value="%s">
      <label>%s</label><input type="number" min="1" max="65535" name="watchdog_happ_capture_port" value="%s">
      <label>%s</label><input type="text" name="watchdog_happ_capture_log" value="%s">
    </div>
    %s
    <div style="margin-top:.6rem">
      <button class="cbi-button cbi-button-apply" name="_watchdog_save_settings" value="1">%s</button>
    </div>
  </div>
</details>]],
        pcdata(_("Watchdog settings")),
        subs_only_hint,
        pcdata(_("Only update subscriptions, do not switch")),
        subs_only_hint,
        getu("watchdog_subscriptions_only", "0") == "1" and "checked" or "",
        check_url_hint,
        pcdata(_("Check URL")),
        check_url_hint,
        pcdata(getu("watchdog_check_url", "https://ifconfig.me/ip")),
        pcdata(_("Proxy URL")),
        pcdata(getu("watchdog_proxy_url", "socks5h://127.0.0.1:10808")),
        pcdata(_("Check interval, sec")),
        pcdata(getu("watchdog_interval", "60")),
        pcdata(_("Failure threshold")),
        pcdata(getu("watchdog_fail_threshold", "3")),
        pcdata(_("Connect timeout, sec")),
        pcdata(getu("watchdog_connect_timeout", "15")),
        pcdata(_("Max request time, sec")),
        pcdata(getu("watchdog_max_time", "20")),
        pcdata(_("Outbound file")),
        pcdata(getu("watchdog_outbound_file", "/etc/xray/04_outbounds.json")),
        pcdata(_("Link converter")),
        pcdata(getu("watchdog_vless2json", "/usr/bin/vless2json.sh")),
        pcdata(_("Mihomo converter")),
        pcdata(getu("watchdog_proxy2mihomo", "/usr/bin/proxy2mihomo.lua")),
        pcdata(_("sing-box converter")),
        pcdata(getu("watchdog_proxy2singbox", "/usr/bin/proxy2singbox.lua")),
        pcdata(_("Managed service")),
        pcdata(getu("watchdog_service_path", "/etc/init.d/xray")),
        pcdata(_("Restart command")),
        pcdata(_("Test command")),
        pcdata(getu("watchdog_test_command", "/usr/bin/xray -c {config}")),
        pcdata(_("Selection mode")),
        getu("watchdog_selection_mode", "random") == "ordered" and " selected" or "",
        pcdata(_("ordered")),
        getu("watchdog_selection_mode", "random") == "random" and " selected" or "",
        pcdata(_("random")),
        getu("watchdog_selection_mode", "random") == "fastest" and " selected" or "",
        pcdata(_("fastest")),
        getu("watchdog_selection_mode", "random") == "stable" and " selected" or "",
        pcdata(_("the most stable")),
        pcdata(_("Find out the exit country")),
        getu("watchdog_country_check", "1") ~= "0" and "checked" or "",
        country_hint,
        pcdata(_("Prefer the same country when switching")),
        country_hint,
        getu("watchdog_prefer_country", "0") == "1" and "checked" or "",
        pcdata(data.countries.home or ""),
        pcdata(_("DPI bypass (experimental)")),
        data.dpi_enabled and "checked" or "",
        pcdata(_("the last resort for links that do not work otherwise: strategies of nfqws2 from zapret2. The button is at the links that failed their last check. When off, no process or rule of it stays on the router")),
        dpi_view.setup(_, pcdata, data.dpi_enabled),
        pcdata(_("Exclude dead links")),
        getu("watchdog_exclude_dead", "0") == "1" and "checked" or "",
        pcdata(_("Exclusion period: hours")),
        pcdata(getu("watchdog_dead_cooldown_hours", "0")),
        pcdata(_("Exclusion period: minutes")),
        pcdata(getu("watchdog_dead_cooldown_minutes", "0")),
        pcdata(_("Test port")),
        pcdata(getu("watchdog_test_port", "10881")),
        pcdata(_("Background link check")),
        getu("watchdog_background_check_enabled", "0") == "1" and "checked" or "",
        pcdata(_("Background check timer, sec")),
        pcdata(getu("watchdog_background_check_interval", "1800")),
        pcdata(_("Batch link check")),
        getu("watchdog_batch_check_enabled", "1") == "1" and "checked" or "",
        pcdata(_("Batch start port")),
        pcdata(getu("watchdog_batch_check_port_start", "10882")),
        pcdata(_("Batch size")),
        pcdata(getu("watchdog_batch_check_batch_size", "64")),
        pcdata(_("Batch concurrency")),
        pcdata(getu("watchdog_batch_check_concurrency", "8")),
        pcdata(_("Fallback to old check")),
        getu("watchdog_batch_check_fallback", "1") == "1" and "checked" or "",
        pcdata(_("Subscriptions file")),
        pcdata(getu("watchdog_subscriptions_file", DEFAULT_SUBSCRIPTIONS_FILE)),
        pcdata(_("Happ capture TTL, sec")),
        pcdata(getu("watchdog_happ_capture_ttl", "600")),
        pcdata(_("Happ capture port")),
        pcdata(getu("watchdog_happ_capture_port", "18088")),
        pcdata(_("Happ capture log")),
        pcdata(getu("watchdog_happ_capture_log", DEFAULT_CAPTURE_LOG)),
        quality_view.settings(getu, function(hash) return list.name(data, hash) end, _, pcdata),
        pcdata(_("Save Watchdog settings")))
    end
  end

  do
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_watchdog_template")
    dv.rawhtml = true
    function dv.cfgvalue()
      local selected = template_choice_by_id(http.formvalue("watchdog_template_kind"))
      local current_path = getu(selected.key, selected.fallback)
      local options = {}
      local template_data = {}
      for __, choice in ipairs(TEMPLATE_CHOICES) do
        local path = getu(choice.key, choice.fallback)
        template_data[choice.id] = {
          path = path,
          text = read_file(path),
          format = choice.format or "jsonc",
          required = choice.required or {}
        }
        options[#options + 1] = string.format(
          "<option value='%s'%s>%s</option>",
          pcdata(choice.id),
          choice.id == selected.id and " selected" or "",
          pcdata(_(choice.label)))
      end
      local template_json = (jsonc.stringify(template_data, true) or "{}"):gsub("</script", "<\\/script")
      return [[
<details class="wd-details">
  <summary>]] .. pcdata(_("Templates editor")) .. [[</summary>
  <div class="box editor-wrap editor-wide" style="margin-top:.5rem">
    <div class="wd-grid" style="margin-bottom:.5rem">
      <label>]] .. pcdata(_("Template type")) .. [[</label>
      <select name="watchdog_template_kind" id="watchdog_template_kind">
        ]] .. table.concat(options, "\n        ") .. [[
      </select>
      <label>]] .. pcdata(_("Template file")) .. [[</label><input type="text" name="watchdog_template_path" value="]] .. pcdata(current_path) .. [[">
    </div>
    <div style="margin-bottom:.4rem;color:var(--tpm-muted)">]] .. pcdata(_("Choose an engine and protocol outbound template, edit it and save it back to its own file. The active path is also stored in UCI settings.")) .. [[</div>
    <textarea class="wd-textarea" name="watchdog_template_text" rows="18" spellcheck="false">]] .. pcdata(template_data[selected.id] and template_data[selected.id].text or "") .. [[</textarea>
    <div style="height:5px"></div>
    <div class="box editor-wrap editor-680" id="watchdog-template-status-box">
      <div id="watchdog_template_status" style="margin:.08rem 0 .14rem 0; font-weight:600"></div>
    </div>
    <div style="margin-top:.5rem">
      <button class="cbi-button cbi-button-apply" name="_watchdog_save_template" value="1">]] .. pcdata(_("Save template")) .. [[</button>
    </div>
  </div>
</details>
<script>
(function(){
  var templateStore = ]] .. template_json .. [[;
  function stripJsonComments(str){
    var out = '', i = 0, n = str.length, inStr = false, esc = false;
    while (i < n) {
      var c = str[i], d = str[i + 1];
      if (inStr) { out += c; if (esc) { esc = false; } else if (c === '\\') { esc = true; } else if (c === '"') { inStr = false; } i++; continue; }
      if (c === '"') { inStr = true; out += c; i++; continue; }
      if (c === '/' && d === '/') { i += 2; while (i < n && str[i] !== '\n') i++; continue; }
      if (c === '/' && d === '*') { i += 2; while (i < n - 1 && !(str[i] === '*' && str[i + 1] === '/')) i++; i += 2; continue; }
      out += c; i++;
    }
    return out;
  }
  function normalizeTemplateJsonc(str){
    var replacements = {
      __ADDRESS__: '127.0.0.1',
      __PORT__: '443',
      __UUID__: '00000000-0000-0000-0000-000000000000',
      __FLOW__: '',
      __NETWORK__: 'tcp',
      __SECURITY__: 'none',
      __SERVER_NAME__: 'example.com',
      __FINGERPRINT__: 'chrome',
      __PUBLIC_KEY__: '',
      __SHORT_ID__: '',
      __SPIDER_X__: '/',
      __HEADER_TYPE__: 'none',
      __REMARKS__: 'template',
      __TEST_PORT__: '10881',
      __OUTBOUND_TAG__: 'proxy',
      __OUTBOUNDS__: '[]',
      __BATCH_INBOUNDS__: '[]',
      __BATCH_OUTBOUNDS__: '[]',
      __BATCH_RULES__: '[]',
      __HY2_AUTH__: 'password',
      __HY2_STREAM_SETTINGS__: '{}',
      __HY2_HYSTERIA_SETTINGS__: '{}',
      __HY2_TLS_SETTINGS__: '{}',
      __HY2_UDPMASKS__: '[]',
      __ALLOW_INSECURE__: 'false',
      __ALLOW_INSECURE_BOOL__: 'false',
      __ALPN__: 'h3',
      __ALPN_ARRAY__: '[]',
      __HY2_ALPN_ARRAY__: '[]'
    };
    return str.replace(/\b__[A-Z0-9_]+__\b/g, function(token){
      return Object.prototype.hasOwnProperty.call(replacements, token) ? replacements[token] : token;
    });
  }
  var sel = document.getElementById('watchdog_template_kind');
  var pathInput = document.querySelector('input[name="watchdog_template_path"]');
  var ta = document.querySelector('textarea[name="watchdog_template_text"]');
  var badge = document.getElementById('watchdog_template_status');
  if (!sel || !pathInput || !ta || !badge) return;
  var current = sel.value || 'vless_outbound';
  function debounce(fn, ms){ var t; return function(){ clearTimeout(t); t = setTimeout(fn, ms); }; }
  function ensureEntry(id){
    if (!templateStore[id]) templateStore[id] = { path: '', text: '' };
    return templateStore[id];
  }
  function rememberCurrent(){
    var item = ensureEntry(current);
    item.path = pathInput.value || '';
    item.text = ta.value || '';
  }
  function loadTemplate(id){
    rememberCurrent();
    current = id || current;
    var item = ensureEntry(current);
    pathInput.value = item.path || '';
    ta.value = item.text || '';
    validate();
  }
  function saveEditorPosition(){
    try {
      sessionStorage.setItem('tpm.watchdog.template.editor', JSON.stringify({
        kind: current,
        pageY: window.scrollY || document.documentElement.scrollTop || 0,
        textY: ta.scrollTop || 0,
        selStart: ta.selectionStart || 0,
        selEnd: ta.selectionEnd || 0,
        focused: document.activeElement === ta ? 'textarea' : (document.activeElement === pathInput ? 'path' : (document.activeElement === sel ? 'select' : ''))
      }));
    } catch(e) {}
  }
  function restoreEditorPosition(){
    try {
      var raw = sessionStorage.getItem('tpm.watchdog.template.editor');
      if (!raw) return;
      sessionStorage.removeItem('tpm.watchdog.template.editor');
      var st = JSON.parse(raw);
      if (st.kind && st.kind !== current && templateStore[st.kind]) {
        sel.value = st.kind;
        loadTemplate(st.kind);
      }
      if (typeof st.textY === 'number') ta.scrollTop = st.textY;
      if (typeof st.selStart === 'number' && typeof st.selEnd === 'number') ta.setSelectionRange(st.selStart, st.selEnd);
      if (st.focused === 'textarea') ta.focus();
      else if (st.focused === 'path') pathInput.focus();
      else if (st.focused === 'select') sel.focus();
      if (typeof st.pageY === 'number') setTimeout(function(){ window.scrollTo(0, st.pageY); }, 0);
    } catch(e) {}
  }
  function validate(){
    var item = ensureEntry(current);
    if (item.format === 'yaml') {
      var text = ta.value || '';
      if (!text.trim()) {
        badge.textContent = ']] .. pcdata(_("YAML template is empty")) .. [[';
        badge.style.color = 'var(--tpm-bad)';
        return;
      }
      var required = item.required || [];
      if (text.indexOf('__GENERATED_OUTBOUND__') >= 0) {
        badge.textContent = ']] .. pcdata(_("Mihomo YAML template placeholders are valid")) .. [[';
        badge.style.color = 'var(--tpm-ok)';
        return;
      }
      for (var i = 0; i < required.length; i++) {
        if (text.indexOf(required[i]) < 0) {
          badge.textContent = ']] .. pcdata(_("Required template placeholder is missing:") .. " ") .. [[' + required[i];
          badge.style.color = 'var(--tpm-bad)';
          return;
        }
      }
      badge.textContent = ']] .. pcdata(_("Mihomo YAML template placeholders are valid")) .. [[';
      badge.style.color = 'var(--tpm-ok)';
      return;
    }
    try {
      JSON.parse(normalizeTemplateJsonc(stripJsonComments(ta.value)));
      badge.textContent = ']] .. pcdata(_("Template JSONC is valid")) .. [[';
      badge.style.color = 'var(--tpm-ok)';
    } catch(e) {
      badge.textContent = '';
      badge.style.color = 'var(--tpm-bad)';
      badge.appendChild(document.createTextNode(']] .. pcdata(_("JSONC error:").." ") .. [[' + e.message + ' '));
      var m = String(e.message || '').match(/position (\d+)/);
      if (m) {
        var pos = parseInt(m[1], 10);
        var jump = document.createElement('a');
        jump.href = '#';
        jump.textContent = ']] .. pcdata(_("jump to error")) .. [[';
        jump.onclick = function(ev){
          ev.preventDefault();
          var p = Math.min(pos, ta.value.length);
          ta.focus();
          ta.setSelectionRange(p, Math.min(p + 1, ta.value.length));
          var before = ta.value.slice(0, p), line = before.split('\n').length;
          var lh = parseFloat(getComputedStyle(ta).lineHeight) || 18;
          ta.scrollTop = Math.max(0, (line - 3) * lh);
        };
        badge.appendChild(jump);
      }
    }
  }
  ta.addEventListener('input', debounce(validate, 200));
  ta.addEventListener('input', rememberCurrent);
  pathInput.addEventListener('input', rememberCurrent);
  sel.addEventListener('change', function(){ loadTemplate(sel.value); });
  var form = sel.closest && sel.closest('form');
  if (form) form.addEventListener('submit', function(e){
    var submitter = e.submitter || document.activeElement;
    var isTemplateSave = submitter && submitter.name === '_watchdog_save_template';
    rememberCurrent();
    if (isTemplateSave) saveEditorPosition();
  }, true);
  validate();
  restoreEditorPosition();
})();
</script>]]
    end
  end

  do
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_watchdog_log")
    dv.rawhtml = true
    -- The line with the proxy and the check URL is written on EVERY tick of
    -- the background check (every watchdog_interval, usually 60s) and makes
    -- up 90%+ of the log, drowning out the events that actually matter
    -- (batch-check results, subscription errors, etc.) in repeated noise.
    -- Visually de-emphasize these heartbeat lines instead of hiding them
    -- outright — the history stays available, but the eye can pick out what
    -- actually matters more easily.
    local function render_log_lines(text)
      local out = {}
      for line in (text .. "\n"):gmatch("([^\n]*)\n") do
        if messages.is_heartbeat(line) then
          out[#out + 1] = "<span class='wd-log-heartbeat'>" .. pcdata(line) .. "</span>"
        elseif line ~= "" then
          out[#out + 1] = pcdata(line)
        else
          out[#out + 1] = ""
        end
      end
      return table.concat(out, "\n")
    end
    function dv.cfgvalue()
      return [[<details class="wd-details"><summary><strong>]] .. pcdata(_("Watchdog log")) .. [[</strong></summary><div class="box editor-wrap" style="margin-top:.5rem"><div style="margin-bottom:.5rem"><button class="cbi-button cbi-button-remove" name="_watchdog_clear_log" value="1">]] .. pcdata(_("Clear log")) .. [[</button></div><style>.wd-log-heartbeat{color:var(--tpm-muted)}</style><pre style="white-space:pre-wrap;max-height:30rem;overflow:auto">]] ..
             render_log_lines(helpers.watchdog_log()) .. [[</pre></div></details>]]
    end
  end
end

return { render = render }
