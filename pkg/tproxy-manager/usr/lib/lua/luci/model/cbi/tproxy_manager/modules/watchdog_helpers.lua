local fs = require "nixio.fs"
local sys = require "luci.sys"
local http = require "luci.http"
local disp = require "luci.dispatcher"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local _ = require "luci.model.cbi.tproxy_manager.i18n"
local proxy_links = require "tproxy_manager.proxy_links"
local subscription_links = require "tproxy_manager.subscription_links"

local M = {}

local WATCHDOG_SCRIPT = "/usr/bin/tproxy-manager-watchdog.sh"
local WATCHDOG_LINK_STATE_DIR = "/tmp/tproxy-manager-watchdog-links"
local WATCHDOG_LOG_FILE = "/tmp/tproxy-manager-watchdog.log"

local md5_cache = {}
local state_cache = {}

local function trim(value)
  return utils.trim(value)
end

local function parse_int(value, fallback)
  if not tostring(value or ""):match("^%d+$") then return fallback end
  return tonumber(value)
end

local function parse_link_line(line)
  return proxy_links.parse_link_line(line)
end

local function run_cmd_capture(cmd)
  local marker = "__TPM_WD_RC__:"
  local wrapped = string.format("(%s) 2>&1; printf '\\n%s%%s' \"$?\"", cmd, marker)
  local out = sys.exec(wrapped) or ""
  local rc = tonumber(out:match(marker .. "([%-%d]+)%s*$")) or 1
  out = out:gsub("\n?" .. marker .. "[%-%d]+%s*$", "")
  return rc, trim(out)
end

function M.run_watchdog_command(args, env)
  local parts = {}
  for key, value in pairs(env or {}) do
    key = tostring(key or "")
    if key:match("^[A-Z0-9_]+$") then
      parts[#parts + 1] = key .. "=" .. utils.shellescape(value)
    end
  end
  parts[#parts + 1] = utils.shellescape(WATCHDOG_SCRIPT)
  for __, arg in ipairs(args or {}) do
    parts[#parts + 1] = utils.shellescape(arg)
  end
  return run_cmd_capture(table.concat(parts, " "))
end

-- Starts the watchdog script without waiting for it. uhttpd kills a CGI process
-- at script_timeout (60 s by default), so anything that scales with the number
-- of links cannot run inside the request: a full check of 55 links takes about
-- two minutes, and the user got "Bad Gateway - The process did not produce any
-- response" even though the scan itself completed and wrote every result. The
-- output goes to the watchdog log the page already displays, and each link's
-- state file is written as it finishes, so the table fills in on any later load.
function M.run_watchdog_command_detached(args, env)
  local parts = {}
  for key, value in pairs(env or {}) do
    key = tostring(key or "")
    if key:match("^[A-Z0-9_]+$") then
      parts[#parts + 1] = key .. "=" .. utils.shellescape(value)
    end
  end
  parts[#parts + 1] = utils.shellescape(WATCHDOG_SCRIPT)
  for __, arg in ipairs(args or {}) do
    parts[#parts + 1] = utils.shellescape(arg)
  end
  -- setsid detaches from the CGI process group, so uhttpd reaping the request
  -- does not take the scan down with it. Output goes to syslog rather than to
  -- WATCHDOG_LOG_FILE: the script already writes its own progress there, so
  -- appending stdout as well printed every line twice in the log box. Anything
  -- the script itself cannot log — a shell-level failure — still ends up in
  -- logread this way instead of being discarded.
  local inner = table.concat(parts, " ") .. " 2>&1 | logger -t tproxy-manager-watchdog"
  return sys.call("setsid sh -c " .. utils.shellescape(inner) .. " >/dev/null 2>&1 &") == 0
end

-- For commands that usually answer in seconds but may also try every server in turn.
local WAIT_SECONDS = 20
function M.run_watchdog_command_waiting(args, env, seconds)
  local parts = {}
  for key, value in pairs(env or {}) do
    key = tostring(key or "")
    if key:match("^[A-Z0-9_]+$") then
      parts[#parts + 1] = key .. "=" .. utils.shellescape(value)
    end
  end
  parts[#parts + 1] = utils.shellescape(WATCHDOG_SCRIPT)
  for __, arg in ipairs(args or {}) do
    parts[#parts + 1] = utils.shellescape(arg)
  end
  return utils.run_waiting(table.concat(parts, " "), seconds or WAIT_SECONDS)
end

-- True when a detached run of the same subcommand is still going. Checked before
-- starting another one: two concurrent scans would fight over the test ports.
function M.watchdog_command_running(subcommand)
  local pattern = "[t]proxy-manager-watchdog.sh " .. tostring(subcommand or "")
  local out = sys.exec("ps w 2>/dev/null | grep -c " .. utils.shellescape(pattern)) or "0"
  return (tonumber(out:match("(%d+)") or "0") or 0) > 0
end

local function read_state_file(path)
  if state_cache[path] ~= nil then
    return state_cache[path]
  end
  local parsed = utils.parse_kv_text(utils.read_file(path))
  state_cache[path] = parsed
  return parsed
end

local function md5_hash(link)
  if md5_cache[link] ~= nil then
    return md5_cache[link]
  end
  local value = proxy_links.hash(link)
  md5_cache[link] = value
  return value
end

-- The links file as it is: { lines, ends, entries, rev }. `ends` are the line ends, so the
-- parts put together again are the same bytes; an entry knows its line. `rev` stands for the
-- content. nil and the reason when an existing file cannot be read.
function M.open_links(path)
  local raw, why = "", nil
  if fs.stat(path) then
    raw, why = utils.read_file_checked(path)
    if not raw then return nil, why end
  end
  local doc = { path = path, entries = {} }
  doc.rev = proxy_links.prime_hashes(raw, true)
  if not doc.rev then
    -- No room for the common run: the file itself, if it is still what was read.
    local sum = sys.exec("md5sum < " .. utils.shellescape(path) .. " 2>/dev/null"):match("^%x+")
    doc.rev = sum and utils.read_file(path) == raw and sum or ""
  end
  local copies = {}
  doc.lines, doc.ends = subscription_links.split(raw)
  for n, line in ipairs(doc.lines) do
    local parsed = parse_link_line(line)
    if parsed then
      local hash = md5_hash(parsed.raw_link)
      copies[hash] = (copies[hash] or 0) + 1
      doc.entries[#doc.entries + 1] = {
        index = #doc.entries + 1,
        line = n,
        hash = hash,
        copy = copies[hash],
        raw_link = parsed.raw_link,
        link = parsed.display_link,
        comment = parsed.comment,
        protocol = parsed.protocol,
        protocol_label = parsed.protocol_label,
        state = hash ~= "" and read_state_file(WATCHDOG_LINK_STATE_DIR .. "/" .. hash .. ".state") or {}
      }
    end
  end
  return doc
end

-- With the subscription database every entry also knows whether its line belongs to a
-- subscription; an equal line that the user has added does not.
function M.parse_links_file(path, db)
  local doc = M.open_links(path)
  if not doc then return {}, "" end
  if db then M.mark_managed(doc, db) end
  return doc.entries, doc.rev
end

function M.mark_managed(doc, db)
  local owned = subscription_links.owned(db, doc.lines)
  for __, entry in ipairs(doc.entries) do entry.managed = owned[entry.line] ~= nil end
  -- One for each line, so that it goes with the line in every change below.
  doc.owned = {}
  for n = 1, #doc.lines do doc.owned[n] = owned[n] or false end
end

-- After the changes: writes into the database where the lines of the subscriptions are
-- now. Returns whether it has changed.
function M.record_managed(doc, db)
  local owned = {}
  for n, hash in ipairs(doc.owned) do if hash then owned[n] = hash end end
  return subscription_links.record(db, doc.lines, owned)
end

-- A comment written after a link in the typed line.
local function typed_comment(parsed)
  return (parsed.external_comment or "") ~= "" and " # " .. parsed.external_comment or nil
end

-- Another address in the line of an entry. Everything around it stays, its comment too,
-- unless a new one is typed.
function M.replace_link(doc, i, parsed)
  local n, old = doc.entries[i].line, doc.entries[i].raw_link
  local line = doc.lines[n]
  local from = line:find(old, 1, true)
  if not from then return nil end
  doc.lines[n] = line:sub(1, from - 1) .. parsed.raw_link .. (typed_comment(parsed) or line:sub(from + #old))
  return true
end

function M.remove_link(doc, i)
  local n = doc.entries[i].line
  table.remove(doc.lines, n); table.remove(doc.ends, n); table.remove(doc.owned, n)
end

-- Two entries change places with their comments; other lines stay where they are.
function M.swap_links(doc, i, k)
  local a, b = doc.entries[i].line, doc.entries[k].line
  doc.lines[a], doc.lines[b] = doc.lines[b], doc.lines[a]
  doc.owned[a], doc.owned[b] = doc.owned[b], doc.owned[a]
  -- The last line of the file may have no end; it stays the last one without it.
  if doc.ends[a] ~= "" and doc.ends[b] ~= "" then doc.ends[a], doc.ends[b] = doc.ends[b], doc.ends[a] end
end

function M.append_link(doc, parsed)
  local n = #doc.lines
  local ending = doc.ends[n] or "\n"
  if ending == "" then
    ending = doc.ends[n - 1] or "\n"
    doc.ends[n] = ending
  end
  doc.lines[n + 1], doc.ends[n + 1] = parsed.raw_link .. (typed_comment(parsed) or ""), ending
  doc.owned[n + 1] = false
end

-- One atomic write. "permissions" still means that the file was written, only its mode
-- could not be set. What is on disk then is compared with what was meant.
function M.write_links(doc)
  local out = {}
  for n, line in ipairs(doc.lines) do out[#out + 1] = line .. doc.ends[n] end
  local text = table.concat(out)
  local wrote, why = utils.secure_write(doc.path, text, true)
  md5_cache = {}
  state_cache = {}
  if (wrote or why == "permissions") and utils.read_file(doc.path) ~= text then return false, "write" end
  return wrote, why
end

function M.validate_links_text(text)
  local line_no = 0
  for line in ((text or "") .. "\n"):gmatch("([^\n]*)\n") do
    line_no = line_no + 1
    local value = trim(line)
    if value ~= "" and not value:match("^#") and not parse_link_line(value) then
      return false, line_no
    end
  end
  return true
end

-- "<hash>:<number among equal links>", the address of one line of the list.
function M.link_place(entry) return entry.hash .. ":" .. (entry.copy or 1) end
function M.find_place(entries, place)
  local hash, copy = tostring(place or ""):match("^(%x+):(%d+)$")
  return hash and M.find_entry_index(entries, hash, tonumber(copy)) or nil
end

-- `copy` is the number of the entry among equal lines, 1 by default.
function M.find_entry_index(entries, hash, copy)
  copy = copy or 1
  for i, entry in ipairs(entries or {}) do
    if entry.hash == hash then
      if copy == 1 then return i end
      copy = copy - 1
    end
  end
  return nil
end

-- "2026-08-12 08:51:19" in a 10%-wide column wrapped at the space, which is
-- readable by luck rather than by design. Date and time become two explicit
-- unbreakable lines instead.
function M.when_html(value, pcdata)
  local text = tostring(value or "-")
  local d, t = text:match("^(%S+)%s+(%S+)$")
  if not d then return "<span class='d'>" .. pcdata(text) .. "</span>" end
  return "<span class='d'>" .. pcdata(d) .. "</span><span class='t'>" .. pcdata(t) .. "</span>"
end

-- Exit countries found by the checks: { [link hash] = "DE", home = "DE" }.
function M.read_countries()
  local out = {}
  for key, country in utils.read_file("/etc/tproxy-manager/watchdog.countries"):gmatch("(%w+) (%u%u)\n") do
    out[key] = country
  end
  return out
end

-- What the last check says about a link: ok, partial (some check addresses did
-- not answer), bad, unsupported by the engine, or unchecked.
function M.link_class(state)
  local status = state and state.LAST_STATUS or ""
  if status == "alive" then
    return (state.LAST_URLS_FAILED or "") ~= "" and "partial" or "ok"
  end
  if status == "dead" then return "bad" end
  if status == "unsupported" then return "unsupported" end
  return "unchecked"
end

-- Links of every subscription by state: { [source key] = { ok = n, bad = n, ... } }.
-- Uses the states already read with the list.
function M.subscription_counts(links, db)
  local counts = {}
  for __, entry in ipairs(links or {}) do
    local item = db.links and db.links[entry.hash]
    if entry.managed ~= false and type(item) == "table" and type(item.sources) == "table" then
      for key in pairs(item.sources) do
        local excluded = db.excluded and db.excluded[key .. "|" .. entry.hash] ~= nil
        local class = excluded and "excluded" or M.link_class(entry.state)
        counts[key] = counts[key] or {}
        counts[key][class] = (counts[key][class] or 0) + 1
      end
    end
  end
  return counts
end

-- The first two are always shown, the rest only when there are such links.
function M.counts_html(counts, pcdata)
  counts = counts or {}
  local out = {}
  local function add(class, css, label, always)
    local n = counts[class] or 0
    if n > 0 or always then
      out[#out + 1] = string.format(
        '<span class="%s"><span class="n">%d</span> <span class="lbl">%s</span></span>', css, n, pcdata(label))
    end
  end
  add("ok", "ok", "OK", true)
  add("bad", "bad", _("Error"), true)
  add("partial", "warn", _("Partial"))
  add("unsupported", "warn", _("Unsupported"))
  add("unchecked", "", _("Not checked"))
  add("excluded", "", _("Excluded"))
  return table.concat(out, "\n")
end

function M.status_label(entry, pcdata)
  local state = entry.state or {}
  local status = state.LAST_STATUS or "unknown"
  local checked = state.LAST_CHECKED_HUMAN or "-"
  local cooldown = state.COOLDOWN_UNTIL_HUMAN or "-"
  local request_text = state.LAST_REQUEST_TIME_TEXT or ""
  if request_text == "" or request_text == "-" then
    local request_ms = tonumber(state.LAST_REQUEST_TIME_MS or "")
    if request_ms and request_ms > 0 then request_text = tostring(request_ms) .. " ms" end
  end
  local speed = ""
  if request_text ~= "" and request_text ~= "-" then
    -- Own line, and never broken inside: inline after the badge the narrow Status
    -- column split the value from its unit ("OK · 700" / "ms").
    speed = "<span class='wd-speed'>" .. pcdata(request_text) .. "</span>"
  end
  if status == "alive" then
    local answered, total = tostring(state.LAST_URLS or ""):match("^(%d+)/(%d+)$")
    if answered and tonumber(answered) < tonumber(total) then
      return "<span class='svc-badge warn' title='" ..
             pcdata(_("Low priority, no answer from:") .. " " .. (state.LAST_URLS_FAILED or "")) ..
             "'>OK " .. answered .. "/" .. total .. "</span>" .. speed, checked
    end
    return "<span class='svc-badge ok'>OK</span>" .. speed, checked
  elseif status == "dead" then
    local suffix = ""
    if cooldown ~= "" and cooldown ~= "-" then
      -- Without the seconds and the year, and without the date when it is today:
      -- the full time is in the title. Each part is unbreakable by itself.
      local day, clock = tostring(cooldown):match("^%d+%-(%d+%-%d+)%s+(%d+:%d+)")
      local short = cooldown
      if day then short = day == os.date("%m-%d") and clock or (day .. " " .. clock) end
      suffix = "<span class='wd-cooldown' title='" .. pcdata(cooldown) .. "'><span>" .. pcdata(_("excluded until")) ..
               "</span> <span>" .. pcdata(short) .. "</span></span>"
    end
    return "<span class='svc-badge err'>" .. pcdata(_("Error")) .. "</span>" .. speed .. suffix, checked
  elseif status == "unsupported" then
    -- Deliberately not an error: nothing was measured and the server was never
    -- contacted. The active engine cannot build this outbound, and switching
    -- engines makes the link usable again with no change to the link itself.
    local reason = state.LAST_REQUEST_TIME_TEXT or ""
    local note = ""
    if reason ~= "" and reason ~= "-" then
      note = "<span class='wd-note'>" .. pcdata(reason) .. "</span>"
    end
    return "<span class='svc-badge warn'>" .. _("Unsupported") .. "</span>" .. note, checked
  end
  return "<span style='color:var(--tpm-muted)'>" .. _("Not checked") .. "</span>", "-"
end

function M.watchdog_log()
  if fs.access(WATCHDOG_LOG_FILE) then
    local rc, out = run_cmd_capture("tail -n 200 " .. utils.shellescape(WATCHDOG_LOG_FILE))
    if rc == 0 and out ~= "" then
      return out
    end
  end
  return _("(log is empty)")
end

function M.clear_watchdog_log()
  return utils.write_file(WATCHDOG_LOG_FILE, "")
end

-- Back to the same place of the link list: its fields come with every button.
function M.redirect_watchdog(extra)
  local list = require "luci.model.cbi.tproxy_manager.modules.watchdog_links"
  local url = disp.build_url("admin", "network", "tproxy_manager") .. "?tab=watchdog"
  local place = list.query(list.params(http.formvalue))
  if place ~= "" then url = url .. "&" .. place end
  if extra and extra ~= "" then
    url = url .. "&" .. extra
  end
  http.redirect(url)
end

function M.save_watchdog_settings(ctx)
  local uci = ctx.uci
  local PKG = ctx.PKG
  local set_err, set_info = ctx.set_err, ctx.set_info

  local interval = parse_int(http.formvalue("watchdog_interval"), 0)
  local fail_threshold = parse_int(http.formvalue("watchdog_fail_threshold"), 0)
  local connect_timeout = parse_int(http.formvalue("watchdog_connect_timeout"), 0)
  local max_time = parse_int(http.formvalue("watchdog_max_time"), 0)
  local cooldown_hours = parse_int(http.formvalue("watchdog_dead_cooldown_hours"), 0)
  local cooldown_minutes = parse_int(http.formvalue("watchdog_dead_cooldown_minutes"), 0)
  local test_port = parse_int(http.formvalue("watchdog_test_port"), 0)
  local background_check_interval = parse_int(http.formvalue("watchdog_background_check_interval"), 0)
  local batch_check_port_start = parse_int(http.formvalue("watchdog_batch_check_port_start"), 0)
  local batch_check_batch_size = parse_int(http.formvalue("watchdog_batch_check_batch_size"), 0)
  local batch_check_concurrency = parse_int(http.formvalue("watchdog_batch_check_concurrency"), 0)
  local happ_capture_ttl = parse_int(http.formvalue("watchdog_happ_capture_ttl"), 0)
  local happ_capture_port = parse_int(http.formvalue("watchdog_happ_capture_port"), 0)
  local mode = trim(http.formvalue("watchdog_selection_mode"))
  local service_path = trim(http.formvalue("watchdog_service_path"))
  local test_command, test_command_err = M.validate_test_command(http.formvalue("watchdog_test_command"))

  if interval < 1 then set_err(_("Interval must be at least 1 second.")); return false end
  if fail_threshold < 1 then set_err(_("Failure threshold must be at least 1.")); return false end
  if connect_timeout < 1 then set_err(_("Connect timeout must be at least 1.")); return false end
  if max_time < connect_timeout then set_err(_("Max time must be greater than or equal to connect timeout.")); return false end
  if cooldown_hours < 0 or cooldown_minutes < 0 or cooldown_minutes > 59 then
    set_err(_("Exclusion period is invalid.")); return false
  end
  if test_port < 1 or test_port > 65535 then set_err(_("Test-instance port must be in range 1..65535.")); return false end
  if background_check_interval < 1 then set_err(_("Background check timer must be at least 1 second.")); return false end
  if happ_capture_ttl < 1 then set_err(_("Happ capture TTL must be at least 1 second.")); return false end
  if happ_capture_port < 1 or happ_capture_port > 65535 then set_err(_("Happ capture port must be in range 1..65535.")); return false end
  if mode ~= "random" and mode ~= "ordered" and mode ~= "fastest" and mode ~= "stable" then set_err(_("Unknown link selection mode.")); return false end
  if service_path == "" or not utils.is_abs_path(service_path) then set_err(_("A valid absolute service path is required.")); return false end
  if not test_command then set_err(test_command_err); return false end
  if batch_check_port_start < 1 or batch_check_port_start > 65535 then set_err(_("Batch check start port must be in range 1..65535.")); return false end
  if batch_check_batch_size < 1 then set_err(_("Batch check size must be at least 1.")); return false end
  if batch_check_concurrency < 1 then set_err(_("Batch check concurrency must be at least 1.")); return false end
  if batch_check_port_start + batch_check_batch_size - 1 > 65535 then set_err(_("Batch check port range exceeds 65535.")); return false end
  if batch_check_port_start <= test_port and (batch_check_port_start + batch_check_batch_size - 1) >= test_port then
    set_err(_("Batch check port range must not include Watchdog TEST_PORT.")); return false
  end
  if batch_check_concurrency > batch_check_batch_size then batch_check_concurrency = batch_check_batch_size end

  local quality, quality_err = require("tproxy_manager.watchdog_quality_view").read_form(function(name) return http.formvalue(name) end, _)
  if not quality then set_err(quality_err); return false end

  -- Not every stored path has an input in this form. Outbound templates are
  -- edited through the dedicated selector; probe-layout templates are internal
  -- service files. This settings transaction must not take ownership of either.
  --
  -- So the distinction that matters is submitted-and-empty (the user cleared a
  -- box: an error) versus not-submitted-at-all (this form does not own the
  -- field: keep what is stored). An absent field falls back to UCI and is only
  -- reported as missing when nothing is stored either.
  local function field(key)
    local submitted = http.formvalue(key)
    if submitted == nil then return trim(uci:get(PKG, "main", key) or "") end
    return trim(submitted)
  end

  local text_fields = {
    -- Stored as one line: addresses separated by single spaces.
    watchdog_check_url = trim((field("watchdog_check_url"):gsub("[,;]?%s+", " "))),
    watchdog_proxy_url = field("watchdog_proxy_url"),
    watchdog_links_file = field("watchdog_links_file"),
    watchdog_outbound_file = field("watchdog_outbound_file"),
    watchdog_vless2json = field("watchdog_vless2json"),
    watchdog_proxy2mihomo = field("watchdog_proxy2mihomo"),
    watchdog_proxy2singbox = field("watchdog_proxy2singbox"),
    watchdog_subscriptions_file = field("watchdog_subscriptions_file"),
    watchdog_share_file = field("watchdog_share_file"),
    watchdog_happ_capture_log = field("watchdog_happ_capture_log"),
  }
  for key, value in pairs(text_fields) do
    if value == "" then
      set_err(_("Required field is empty:").." " .. key .. ".")
      return false
    end
    if key:match("_file$") or key == "watchdog_vless2json" or key == "watchdog_proxy2mihomo" or key == "watchdog_proxy2singbox" or key == "watchdog_happ_capture_log" then
      if not utils.is_abs_path(value) then
        set_err(_("Invalid absolute path for").." " .. key .. ".")
        return false
      end
    end
  end

  -- Every staged change is recorded. Roughly thirty options are written here;
  -- discarding the results meant a failure part-way through was committed as
  -- a half-formed watchdog configuration and still reported as saved.
  -- utils.uci_stage() decides set-vs-delete in one place and judges a delete
  -- by whether the option is gone, not by uci:delete's return code (which is
  -- false whenever the option was not there to begin with).
  local stage_ok = true
  local function S(k, v)
    if not utils.uci_stage(uci, PKG, "main", k, v) then stage_ok = false end
  end

  for key, value in pairs(text_fields) do S(key, value) end
  S("watchdog_interval", tostring(interval))
  S("watchdog_fail_threshold", tostring(fail_threshold))
  S("watchdog_connect_timeout", tostring(connect_timeout))
  S("watchdog_max_time", tostring(max_time))
  S("watchdog_service_path", service_path)
  S("watchdog_restart_cmd", "restart")
  -- Only when the field was actually edited. This form belongs to the watchdog,
  -- not to the engine switch, and saving it used to re-assert whatever the input
  -- happened to be showing -- which is how a command for one engine survived a
  -- switch to another and then failed every probe.
  local test_command_edited = (test_command ~= (uci:get(PKG, "main", "watchdog_test_command") or ""))
  if test_command_edited then
    S("watchdog_test_command", test_command)
  end
  S("watchdog_selection_mode", mode)
  for key, value in pairs(quality) do S(key, value) end
  S("watchdog_country_check", http.formvalue("watchdog_country_check") and "1" or "0")
  S("watchdog_prefer_country", http.formvalue("watchdog_prefer_country") and "1" or "0")
  local dpi_was = uci:get(PKG, "main", "watchdog_dpi_enabled") == "1"
  S("watchdog_dpi_enabled", http.formvalue("watchdog_dpi_enabled") and "1" or "0")
  S("watchdog_exclude_dead", http.formvalue("watchdog_exclude_dead") and "1" or "0")
  S("watchdog_dead_cooldown_hours", tostring(cooldown_hours))
  S("watchdog_dead_cooldown_minutes", tostring(cooldown_minutes))
  S("watchdog_test_port", tostring(test_port))
  S("watchdog_subscriptions_only", http.formvalue("watchdog_subscriptions_only") and "1" or "0")
  S("watchdog_background_check_enabled", http.formvalue("watchdog_background_check_enabled") and "1" or "0")
  S("watchdog_background_check_interval", tostring(background_check_interval))
  S("watchdog_batch_check_enabled", http.formvalue("watchdog_batch_check_enabled") and "1" or "0")
  S("watchdog_batch_check_port_start", tostring(batch_check_port_start))
  S("watchdog_batch_check_batch_size", tostring(batch_check_batch_size))
  S("watchdog_batch_check_concurrency", tostring(batch_check_concurrency))
  S("watchdog_batch_check_fallback", http.formvalue("watchdog_batch_check_fallback") and "1" or "0")
  S("watchdog_happ_capture_ttl", tostring(happ_capture_ttl))
  S("watchdog_happ_capture_port", tostring(happ_capture_port))
  if ctx.engines and ctx.proxy_engine then
    -- The active engine's profile is part of this save: the watchdog service
    -- path and test command it mirrors are set right above. Staging it
    -- silently meant a failure here was committed with everything else.
    --
    -- Which fields the user actually edited travels with the call. Skipping the
    -- live write above was not enough on its own: the profile save reads the live
    -- key too, so an untouched form still copied a stale command -- an Xray one
    -- while Mihomo was active -- over the correct mihomo_profile_test_command.
    if not ctx.engines.save_legacy_to_profile(uci, PKG, ctx.proxy_engine,
      { edited = { watchdog_test_command = test_command_edited } }) then
      stage_ok = false
    end
  end

  -- Nothing is committed once any part of the set failed to stage: a partial
  -- watchdog configuration is what makes it probe one engine while restarting
  -- another.
  if not stage_ok then
    uci:revert(PKG)
    set_info(nil)
    set_err(_("Failed to save settings."))
    return false
  end

  -- Not committed means nothing was saved: report failure instead of the
  -- unconditional success message this used to show.
  local ok_c, why_c = utils.commit_uci(uci, PKG)
  if not ok_c and why_c == "commit" then
    -- Drop the staged set as well: left pending, it would be swept into the
    -- next unrelated commit from any other tab.
    uci:revert(PKG)
    set_info(nil)
    set_err(_("Failed to save settings."))
    return false
  end
  -- DPI bypass of the working link follows its switch at once.
  sys.call("/etc/init.d/tproxy-manager-dpi enabled 2>/dev/null && /etc/init.d/tproxy-manager-dpi start >/dev/null 2>&1")
  -- The link may have been applied while the option was off, without its strategy.
  if not dpi_was and http.formvalue("watchdog_dpi_enabled") then M.run_watchdog_command_detached({ "dpi-apply" }) end
  set_err(nil)
  if ok_c then
    set_info(_("Watchdog settings saved."))
  else
    set_info(nil)
    set_err(_("Settings saved, but the configuration file permissions could not be secured."))
  end
  return true
end

function M.validate_test_command(value)
  value = trim(value)
  if value == "" then return nil, _("Test start command is required.") end
  return value
end

local template_placeholder_values = {
  __ADDRESS__ = "127.0.0.1",
  __PORT__ = "443",
  __UUID__ = "00000000-0000-0000-0000-000000000000",
  __FLOW__ = "",
  __NETWORK__ = "tcp",
  __SECURITY__ = "none",
  __SERVER_NAME__ = "example.com",
  __FINGERPRINT__ = "chrome",
  __PUBLIC_KEY__ = "",
  __SHORT_ID__ = "",
  __SPIDER_X__ = "/",
  __HEADER_TYPE__ = "none",
  __REMARKS__ = "template",
  __TEST_PORT__ = "10881",
  __OUTBOUND_TAG__ = "proxy",
  __OUTBOUNDS__ = "[]",
  __BATCH_INBOUNDS__ = "[]",
  __BATCH_OUTBOUNDS__ = "[]",
  __BATCH_RULES__ = "[]",
  __HY2_AUTH__ = "password",
  __HY2_STREAM_SETTINGS__ = "{}",
  __HY2_HYSTERIA_SETTINGS__ = "{}",
  __HY2_TLS_SETTINGS__ = "{}",
  __HY2_UDPMASKS__ = "[]",
  __ALLOW_INSECURE__ = "false",
  __ALLOW_INSECURE_BOOL__ = "false",
  __ALPN__ = "h3",
  __ALPN_ARRAY__ = "[]",
  __HY2_ALPN_ARRAY__ = "[]"
}

function M.normalize_template_jsonc_for_validation(text)
  local out = tostring(text or "")
  for placeholder, value in pairs(template_placeholder_values) do
    out = out:gsub(placeholder, value)
  end
  return out
end

function M.validate_template_jsonc_text(text)
  return utils.validate_jsonc_text(M.normalize_template_jsonc_for_validation(text))
end

M.trim = trim
M.parse_link_line = parse_link_line
M.read_file = utils.read_file
M.write_file = utils.write_file
M.validate_jsonc_text = utils.validate_jsonc_text
M.parse_kv_text = utils.parse_kv_text

return M
