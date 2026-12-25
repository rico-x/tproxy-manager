#!/usr/bin/lua

local jsonc = require "luci.jsonc"
local xray_outbound = require "tproxy_manager.xray_outbound"
local engine_service = require "tproxy_manager.engine_service"

local ENGINE = { id = "xray", label = "Xray", service = "/etc/init.d/xray" }

local API_URL = "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=20"
-- The cache lives inside a root-only directory rather than directly in
-- world-writable /tmp: it supplies the download URL that install() hands to
-- curl, so whoever can write it decides which binary root installs.
local CACHE_DIR = "/tmp/tproxy-manager-xray-cache"
local CACHE_FILE = CACHE_DIR .. "/releases.json"
local LEGACY_CACHE_FILE = "/tmp/tproxy-manager-xray-releases.json"
local BACKUP_DIR = "/tmp/tproxy-manager-xray-backup"
local BACKUP_FILE = BACKUP_DIR .. "/xray.previous"
local BACKUP_META = BACKUP_DIR .. "/xray.previous.version"
local MIN_HY2_VERSION = "26.3.27"

local function trim(value)
  -- Assigning first truncates gsub's second return value (the replacement
  -- count). Returning it straight through made every caller receive two
  -- values, and `tonumber(trim(x))` then read that count as the numeric
  -- base -- an outright error for a count of 0 or 1.
  local text = tostring(value or ""):gsub("\r", ""):gsub("^%s+", ""):gsub("%s+$", "")
  return text
end

local function shellescape(value)
  value = tostring(value or "")
  if value == "" then return "''" end
  return "'" .. value:gsub("'", "'\\''") .. "'"
end

local function read_file(path)
  local fh = io.open(path, "rb")
  if not fh then return "" end
  local data = fh:read("*a") or ""
  fh:close()
  return data
end

-- Lua 5.1 returns true from close() whatever the command did, so the exit code is
-- printed by the shell itself.
local function exec_capture(cmd)
  local p = io.popen("( " .. cmd .. " ) 2>&1; printf '\\n%d' $?")
  if not p then return 1, "" end
  local out = p:read("*a") or ""
  p:close()
  local body, code = out:match("^(.*)\n(%d+)$")
  return tonumber(code) or 1, trim(body or out)
end

local function exec_ok(cmd)
  local rc = os.execute(cmd)
  return rc == true or rc == 0
end

local function file_exists(path)
  local fh = io.open(path, "rb")
  if fh then fh:close(); return true end
  return false
end

local function ensure_dir(path)
  return exec_ok("mkdir -p " .. shellescape(path) .. " >/dev/null 2>&1")
end

-- Paths this script must never delete or claim ownership of. ensure_private_dir()
-- WIPES what it cannot trust, and a shared root can never pass the "root-only"
-- test — /tmp is mode 1777 by definition — so a path resolved to one by accident
-- would have had root run `rm -rf /tmp`. An explicit refusal list plus a minimum
-- depth, so the shallowest thing that can ever be touched is a NAMED CHILD of a
-- system directory rather than the directory itself.
local DANGEROUS_PATHS = {
  [""] = true, ["."] = true, [".."] = true, ["/"] = true,
  ["/bin"] = true, ["/dev"] = true, ["/dev/shm"] = true, ["/etc"] = true,
  ["/etc/config"] = true, ["/lib"] = true, ["/mnt"] = true, ["/overlay"] = true,
  ["/proc"] = true, ["/root"] = true, ["/sbin"] = true, ["/sys"] = true,
  ["/tmp"] = true, ["/usr"] = true, ["/usr/bin"] = true, ["/usr/lib"] = true,
  ["/usr/sbin"] = true, ["/var"] = true, ["/var/lock"] = true,
  ["/var/log"] = true, ["/var/run"] = true, ["/var/tmp"] = true, ["/www"] = true,
}

local function owned_path_ok(path)
  path = tostring(path or "")
  if DANGEROUS_PATHS[path] then return false end
  if path:sub(1, 1) ~= "/" then return false end          -- absolute only
  if path:sub(-1) == "/" then return false end            -- no trailing slash
  if path:find("//", 1, true) then return false end
  if path:find("/%.%.?/") or path:match("/%.%.?$") then return false end
  local depth = 0
  for _ in path:gmatch("[^/]+") do depth = depth + 1 end
  return depth >= 2
end

local function remove_path(path)
  -- Refuses rather than deletes.
  if not owned_path_ok(path) then return false end
  return exec_ok("rm -rf " .. shellescape(path) .. " >/dev/null 2>&1")
end

-- The rollback store and the release cache live under fixed, predictable names in
-- the world-writable /tmp, so anything already sitting at one of those paths may
-- have been planted by an unprivileged local process. `mkdir -p` would happily
-- adopt such a directory (or follow a symlink out of /tmp), root would then write
-- the previous binary inside a location that process controls, and the next
-- rollback would copy whatever it finds there over /usr/bin/xray and restart it
-- as root. So the store is inspected before it is trusted: only a real directory
-- owned by root that nobody else can write to qualifies.
local function path_facts(path)
  local rc, out = exec_capture("ls -ldn " .. shellescape(path))
  if rc ~= 0 or out == "" then return nil end
  local mode, uid = out:match("^(%S+)%s+%S+%s+(%d+)")
  if not mode or #mode < 10 then return nil end
  return {
    kind = mode:sub(1, 1),
    uid = uid,
    group_write = mode:sub(6, 6) == "w",
    other_write = mode:sub(9, 9) == "w",
  }
end

local function root_only(path, kind)
  local f = path_facts(path)
  return f ~= nil and f.kind == kind and f.uid == "0"
    and not f.group_write and not f.other_write
end

-- Wipes and recreates the path unless it is already a directory only root can
-- write to. `rm -rf` on a symlink removes the link itself, never its target, and
-- `mkdir` without -p fails if a racing process re-creates the path — so this
-- either yields a trustworthy directory or fails closed.
local function ensure_private_dir(path)
  -- Screened FIRST, before anything is deleted.
  if not owned_path_ok(path) then return false end
  if not root_only(path, "d") then
    remove_path(path)
    if not exec_ok("mkdir -m 0700 " .. shellescape(path) .. " >/dev/null 2>&1") then return false end
  end
  return root_only(path, "d")
end

-- Gate for anything root is about to install, execute or parse out of /tmp.
local function trusted_file(path)
  return root_only(path, "-")
end

-- Writes through a uniquely named temp file inside the target's own directory and
-- renames it over the target.
--
-- "Remove the path, then open it" is not enough: between the unlink and the open
-- another process can put the symlink back, and root then writes through it into
-- a file it never chose. rename(2) has no such window — it swaps the directory
-- entry itself, atomically, and cannot be redirected by a symlink left at the
-- destination. The temp name is unique so two concurrent runs cannot collide.
--
-- The directory MUST already be one only root can write to; otherwise the temp
-- file itself would be substitutable and the write is refused instead.
local function write_file(path, data)
  if not owned_path_ok(path) then return false end
  local dir = tostring(path):match("^(.*)/[^/]+$") or ""
  if not root_only(dir, "d") then return false end
  local tmp
  for _ = 1, 8 do
    local cand = string.format("%s/.tmp.%d.%d", dir, math.random(1, 10 ^ 9), math.random(1, 10 ^ 9))
    if not path_facts(cand) then tmp = cand; break end
  end
  if not tmp then return false end
  local fh = io.open(tmp, "wb")
  if not fh then return false end
  fh:write(data or "")
  fh:close()
  exec_ok("chmod 0600 " .. shellescape(tmp) .. " >/dev/null 2>&1")
  if not os.rename(tmp, path) then
    remove_path(tmp)
    return false
  end
  return trusted_file(path)
end

-- Reads a file only if root alone could have written it. Anything else is
-- discarded rather than parsed.
local function read_trusted_file(path)
  if not trusted_file(path) then
    if path_facts(path) then remove_path(path) end
    return ""
  end
  return read_file(path)
end

local function command_output(cmd)
  local p = io.popen(cmd .. " 2>/dev/null")
  if not p then return "" end
  local out = trim(p:read("*a") or "")
  p:close()
  return out
end

local function number_output(cmd)
  local out = command_output(cmd)
  return tonumber(out:match("(%d+)") or "") or 0
end

local function file_size_kb(path)
  if not file_exists(path) then return 0 end
  return number_output("du -k " .. shellescape(path) .. " | awk '{print $1}'")
end

local function fs_available_kb(path)
  local dir = path:match("^(.*)/[^/]+$") or path
  local out = command_output("df -k " .. shellescape(dir) .. " | awk 'NR==2 {print $4}'")
  return tonumber(out:match("(%d+)") or "") or 0
end

local function detect_xray_bin()
  local env_bin = trim(os.getenv("XRAY_BIN"))
  if env_bin ~= "" then return env_bin end
  if file_exists("/usr/bin/xray") then return "/usr/bin/xray" end
  if file_exists("/usr/sbin/xray") then return "/usr/sbin/xray" end
  local found = command_output("command -v xray")
  return found ~= "" and found or "/usr/bin/xray"
end

local function uname_m()
  return command_output("uname -m")
end

local function asset_for_arch(arch)
  arch = trim(arch):lower()
  local map = {
    ["x86_64"] = "Xray-linux-64.zip",
    ["amd64"] = "Xray-linux-64.zip",
    ["i386"] = "Xray-linux-32.zip",
    ["i486"] = "Xray-linux-32.zip",
    ["i586"] = "Xray-linux-32.zip",
    ["i686"] = "Xray-linux-32.zip",
    ["aarch64"] = "Xray-linux-arm64-v8a.zip",
    ["arm64"] = "Xray-linux-arm64-v8a.zip",
    ["armv8l"] = "Xray-linux-arm64-v8a.zip",
    ["armv7l"] = "Xray-linux-arm32-v7a.zip",
    ["armv6l"] = "Xray-linux-arm32-v6.zip",
    ["armv5l"] = "Xray-linux-arm32-v5.zip",
    ["mips"] = "Xray-linux-mips32.zip",
    ["mipsel"] = "Xray-linux-mips32le.zip",
    ["mips64"] = "Xray-linux-mips64.zip",
    ["mips64el"] = "Xray-linux-mips64le.zip",
    ["riscv64"] = "Xray-linux-riscv64.zip",
    ["loongarch64"] = "Xray-linux-loong64.zip",
    ["loong64"] = "Xray-linux-loong64.zip",
  }
  return map[arch] or ""
end

local function parse_version(value)
  local a, b, c = tostring(value or ""):match("v?(%d+)%.(%d+)%.(%d+)")
  if not a then return nil end
  return { tonumber(a), tonumber(b), tonumber(c) }
end

local function version_string(value)
  local v = parse_version(value)
  return v and string.format("%d.%d.%d", v[1], v[2], v[3]) or ""
end

local function compare_versions(a, b)
  local va, vb = parse_version(a), parse_version(b)
  if not va or not vb then return nil end
  for i = 1, 3 do
    if va[i] < vb[i] then return -1 end
    if va[i] > vb[i] then return 1 end
  end
  return 0
end

local function current_version(bin)
  local rc, out = exec_capture(shellescape(bin) .. " version")
  if rc ~= 0 then return "", out end
  return version_string(out), out
end

local function fetch_releases(force)
  local store_ok = ensure_private_dir(CACHE_DIR)
  -- Earlier versions kept the cache directly in /tmp; drop that file once the
  -- private store exists.
  if store_ok then remove_path(LEGACY_CACHE_FILE) end
  local raw = store_ok and read_trusted_file(CACHE_FILE) or ""
  if raw ~= "" and not force then
    return raw
  end
  local cmd = "curl -fsSL --connect-timeout 8 --max-time 25 -H " ..
    shellescape("Accept: application/vnd.github+json") .. " " .. shellescape(API_URL)
  local rc, out = exec_capture(cmd)
  if rc == 0 and out:match("^%[") then
    -- Caching is an optimisation: if the store cannot be trusted, work from what
    -- was just fetched rather than persisting it somewhere unsafe.
    if store_ok then write_file(CACHE_FILE, out) end
    return out
  end
  if raw ~= "" then return raw end
  return nil, out ~= "" and out or "unable to fetch GitHub releases"
end

local function parse_releases(force)
  local raw, err = fetch_releases(force)
  if not raw then return nil, err end
  local ok, parsed = pcall(jsonc.parse, raw)
  if not ok or type(parsed) ~= "table" then return nil, "invalid GitHub releases response" end
  return parsed
end

local function asset_urls(release, asset_name)
  if type(release) ~= "table" or type(release.assets) ~= "table" then return nil, nil end
  local zip_url, dgst_url
  for _, asset in ipairs(release.assets) do
    if type(asset) == "table" then
      if asset.name == asset_name then zip_url = asset.browser_download_url end
      if asset.name == asset_name .. ".dgst" then dgst_url = asset.browser_download_url end
    end
  end
  return zip_url, dgst_url
end

-- The page needs four fields per release, and the raw GitHub answer is 2.6 MB of
-- JSON. The short list is stored next to it on every download, and a page view
-- reads only that and never the network: opening the tab with no cache and
-- GitHub unreachable used to wait for curl four times over.
local function index_path(cache_file)
  return (cache_file:gsub("%.json$", "")) .. ".index"
end

local function write_index(cache_file, items)
  local lines = {}
  for _, item in ipairs(items) do
    lines[#lines + 1] = table.concat({ item.tag, item.published_at,
      item.prerelease and "1" or "0", item.asset }, "\t")
  end
  write_file(index_path(cache_file), table.concat(lines, "\n") .. "\n")
end

local function read_index(cache_file)
  local items = {}
  for line in read_trusted_file(index_path(cache_file)):gmatch("[^\n]+") do
    local tag, published, pre, asset = line:match("^([^\t]*)\t([^\t]*)\t([01])\t(.*)$")
    if tag then
      items[#items + 1] = { tag = tag, published_at = published, prerelease = pre == "1", asset = asset }
    end
  end
  return items
end

local function releases_with_asset(asset_name, force)
  local releases, err = parse_releases(force)
  if not releases then return nil, err end
  local out = {}
  for _, release in ipairs(releases) do
    local zip_url, dgst_url = asset_urls(release, asset_name)
    if zip_url and dgst_url then
      out[#out + 1] = {
        tag = release.tag_name or "",
        name = release.name or "",
        published_at = release.published_at or "",
        prerelease = release.prerelease == true,
        zip_url = zip_url,
        dgst_url = dgst_url,
        asset = asset_name,
      }
    end
  end
  if #out > 0 and trusted_file(CACHE_FILE) then write_index(CACHE_FILE, out) end
  return out
end


-- Items for a page view: the short list, or the cached answer of an older
-- version of this script, or nothing.
local function cached_items(asset_name)
  if not ensure_private_dir(CACHE_DIR) then return {} end
  local items = read_index(CACHE_FILE)
  if #items == 0 and read_trusted_file(CACHE_FILE) ~= "" then
    items = releases_with_asset(asset_name, false) or {}
  end
  return items
end

local function latest_stable(items)
  for _, item in ipairs(items or {}) do
    if not item.prerelease then return item end
  end
  return nil
end

local function find_release(items, tag)
  tag = trim(tag)
  for _, item in ipairs(items or {}) do
    if item.tag == tag then return item end
  end
  return nil
end

local function print_kv(key, value)
  print(tostring(key) .. "=" .. tostring(value or ""))
end

local function print_items(items)
  for _, item in ipairs(items) do
    print(table.concat({
      item.tag,
      item.published_at,
      item.prerelease and "1" or "0",
      item.asset
    }, "\t"))
  end
end

local function command_status(force, cached)
  local bin = detect_xray_bin()
  local arch = uname_m()
  local asset = asset_for_arch(arch)
  local cur_version, raw_version = current_version(bin)
  local items, err = nil, nil
  if asset ~= "" then
    if cached then items = cached_items(asset) else items, err = releases_with_asset(asset, force) end
  end
  local latest = items and latest_stable(items) or nil
  local latest_version = latest and version_string(latest.tag) or ""
  local cmp = latest_version ~= "" and cur_version ~= "" and compare_versions(cur_version, latest_version) or nil
  local status, color = "unknown", "gray"
  if cmp == 0 then status, color = "latest", "green"
  elseif cmp and cmp < 0 then status, color = "older", "blue"
  elseif cmp and cmp > 0 then status, color = "newer", "orange" end
  local hy2_cmp = cur_version ~= "" and compare_versions(cur_version, MIN_HY2_VERSION) or nil

  print_kv("XRAY_BIN", bin)
  print_kv("CURRENT_VERSION", cur_version)
  print_kv("CURRENT_VERSION_RAW", raw_version:gsub("\n", " | "))
  print_kv("ARCH", arch)
  print_kv("ASSET", asset)
  print_kv("LATEST_TAG", latest and latest.tag or "")
  print_kv("LATEST_VERSION", latest_version)
  print_kv("STATUS", status)
  print_kv("STATUS_COLOR", color)
  print_kv("MIN_HY2_VERSION", MIN_HY2_VERSION)
  print_kv("HY2_SUPPORTED", (hy2_cmp and hy2_cmp >= 0) and "1" or "0")
  print_kv("BACKUP_FILE", file_exists(BACKUP_FILE) and BACKUP_FILE or "")
  print_kv("BACKUP_VERSION", trim(read_file(BACKUP_META)))
  if err then print_kv("ERROR", err) end
  return items or {}
end

local function command_list(force)
  local asset = asset_for_arch(uname_m())
  if asset == "" then
    io.stderr:write("unsupported architecture\n")
    os.exit(1)
  end
  local items, err = releases_with_asset(asset, force)
  if not items then
    io.stderr:write(tostring(err) .. "\n")
    os.exit(1)
  end
  print_items(items)
end

--------------------------------------------------------------------------
-- The live config against another Xray version
--------------------------------------------------------------------------

local function uci_get(key, fallback)
  local value = command_output("uci -q get " .. shellescape(key))
  return value ~= "" and value or fallback
end

-- The file the Watchdog writes an applied link to. Not xray_profile_managed_file:
-- nothing writes Xray's link there, and an install that predates the role layout
-- keeps it elsewhere, for example in 03_outbounds.json.
local function managed_outbound_file()
  local fallback = uci_get("tproxy-manager.main.xray_profile_outbound_file", "/etc/xray/04_outbounds.json")
  if uci_get("tproxy-manager.main.proxy_engine", "xray") ~= "xray" then return fallback end
  return uci_get("tproxy-manager.main.watchdog_outbound_file", fallback)
end

-- The managed outbound file rewritten for the given version; nil when it already
-- fits. Other files belong to the user and are never rewritten.
local function adapted_managed(version)
  local path = managed_outbound_file()
  local raw = read_file(path)
  if raw == "" then return nil end
  local ok, parsed = pcall(jsonc.parse, raw)
  if not ok or not xray_outbound.adapt(parsed, version) then return nil end
  local text = jsonc.stringify(parsed, true)
  return text and { path = path, text = text .. "\n" } or nil
end

-- Writing is split in two: everything that needs space or can be refused happens in
-- stage_managed, before the binary is touched, and commit_managed only renames.
local function discard_managed(change)
  if change then os.remove(change.path .. ".tmp") end
end

local function stage_managed(change)
  if not change then return true end
  local tmp = change.path .. ".tmp"
  local fh = io.open(tmp, "wb")
  local written = fh and fh:write(change.text)
  if fh then written = fh:close() and written end
  -- cp keeps the mode and owner of the live file; only the contents change.
  local ok = written and read_file(tmp) == change.text
    and exec_ok("chmod 0600 " .. shellescape(tmp))
    and exec_ok("cp -p " .. shellescape(change.path) .. " " .. shellescape(change.path .. ".previous"))
    and exec_ok("cmp -s " .. shellescape(change.path) .. " " .. shellescape(change.path .. ".previous"))
  if not ok then discard_managed(change) end
  return ok and true or false
end

local function commit_managed(change)
  if not change then return true end
  local ok = os.rename(change.path .. ".tmp", change.path)
  if not ok then discard_managed(change) end
  return ok and true or false
end

-- Back to the file the previous binary was using; .previous stays as a copy.
local function restore_managed(change)
  if not change then return true end
  local copy, tmp = change.path .. ".previous", change.path .. ".tmp"
  return exec_ok("cp -p " .. shellescape(copy) .. " " .. shellescape(tmp))
    and exec_ok("cmp -s " .. shellescape(copy) .. " " .. shellescape(tmp))
    and os.rename(tmp, change.path) and true or false
end

local function save_managed(change)
  return stage_managed(change) and commit_managed(change)
end

local function test_config(bin, dir)
  local assets = uci_get("xray.config.datadir", "/usr/share/xray")
  local rc, out = exec_capture("XRAY_LOCATION_ASSET=" .. shellescape(assets) .. " " ..
    shellescape(bin) .. " -test -format json -confdir " .. shellescape(dir))
  -- Xray logs from another thread, so the error is not always the last line.
  return rc == 0, out:match("Failed to start:[^\n]*") or out:match("([^\n]*)$")
end

local function live_config_dir()
  return managed_outbound_file():match("^(.*)/[^/]+$") or "/etc/xray"
end

-- Refuses a version that cannot read a config the current one can. A config that
-- is already broken, or absent, is no reason to block the change: it may be the
-- cure. Unless Xray still runs on what it loaded before the config broke: a restart
-- would stop it, whatever the version. For the same reason the current version has to
-- accept the config while Xray runs, even when the new one does: it is what comes back
-- if the new one does not start. The second value tells the caller what to
-- expect from the new binary: true when it accepted the whole config, otherwise nil
-- and its complaint.
local function check_new_binary(old_bin, new_bin, change, work, before)
  local dir = live_config_dir()
  if command_output("ls " .. shellescape(dir) .. "/*.json") == "" then
    if not before or not read_file("/proc/" .. before.pid .. "/cmdline"):find(dir, 1, true) then return true end
    return false, engine_service.no_way_back(ENGINE, "there is no configuration in " .. dir)
  end

  local shadow = work .. "/confdir"
  if not exec_ok("mkdir -m 0700 " .. shellescape(shadow) .. " && cp " ..
      shellescape(dir) .. "/*.json " .. shellescape(shadow) .. "/") then
    return false, "unable to copy the Xray configuration for a check"
  end
  if change then
    local fh = io.open(shadow .. "/" .. change.path:match("([^/]+)$"), "wb")
    local ok = fh and fh:write(change.text)
    if fh then ok = fh:close() and ok end
    if not ok then return false, "unable to prepare the Xray configuration for a check" end
  end
  exec_ok("chmod 0755 " .. shellescape(new_bin))
  local ok, why = test_config(new_bin, shadow)
  if ok then
    if before and file_exists(old_bin) then
      local back, back_why = test_config(old_bin, dir)
      if not back then return false, engine_service.no_way_back(ENGINE, back_why) end
    end
    return true, true
  end
  if not file_exists(old_bin) or not test_config(old_bin, dir) then
    if not before then return true, nil, why end
    return false, "the configuration in " .. dir .. " is broken, and Xray runs only because it was loaded earlier." ..
      " Fix it first, or stop Xray to change the version anyway: " .. why
  end
  return false, "this Xray version does not accept the current configuration in " .. dir .. ": " .. why
end

-- After the binary has been replaced: the converted file goes live, the whole config
-- is checked once more by the binary that will run it, and Xray has to start. On any
-- failure the previous binary (copy) and file come back. Returns ok, then the error or
-- a remark.
local function finish_change(bin, copy, change, was_accepted, before)
  local ok, why, config_back = commit_managed(change), nil, false
  if not ok then
    why, config_back = "could not write " .. change.path, true
  elseif was_accepted then
    ok, why = test_config(bin, live_config_dir())
    if not ok then why = "the new version rejected the configuration: " .. why end
  end
  if ok then
    ok, why = engine_service.restart(ENGINE, before)
    if ok then return true, why end
  end
  config_back = config_back or restore_managed(change)
  if not config_back then why = why .. "; the previous configuration is in " .. change.path .. ".previous" end
  return false, engine_service.undo(ENGINE, bin, copy, before, why, config_back and "version and configuration were")
end

local function sha256_file(path)
  local rc, out = exec_capture("sha256sum " .. shellescape(path))
  if rc ~= 0 then return "" end
  return trim(out:match("^([0-9a-fA-F]+)") or ""):lower()
end

local function download_file(url, path)
  local cmd = "curl -fL --connect-timeout 10 --max-time 120 -o " .. shellescape(path) .. " " .. shellescape(url)
  local rc, out = exec_capture(cmd)
  return rc == 0, out
end

local function replace_xray_binary(bin, unpacked, old_version)
  local bin_dir = bin:match("^(.*)/[^/]+$") or "/usr/bin"
  local needed_kb = file_size_kb(unpacked)
  local current_kb = file_size_kb(bin)
  local available_kb = fs_available_kb(bin_dir)
  local reserve_kb = 1024

  if needed_kb > 0 and (available_kb + current_kb) < (needed_kb + reserve_kb) then
    return false, string.format(
      "not enough overlay space: need %d KB, available after removing old binary %d KB",
      needed_kb + reserve_kb,
      available_kb + current_kb
    )
  end

  -- Refuse rather than write the rollback copy into a directory that is not
  -- exclusively root's: the whole point of the store is that rollback can trust
  -- what it finds there.
  if not ensure_private_dir(BACKUP_DIR) then
    return false, "refusing to install: " .. BACKUP_DIR ..
      " is not a directory only root can write to"
  end
  ensure_dir(bin_dir)
  remove_path(BACKUP_FILE)
  remove_path(BACKUP_META)

  local have_old = file_exists(bin)
  if have_old then
    local rc, out = exec_capture("cp " .. shellescape(bin) .. " " .. shellescape(BACKUP_FILE) ..
      " && chmod 0755 " .. shellescape(BACKUP_FILE))
    if rc ~= 0 then return false, "unable to create temporary backup: " .. out end
    write_file(BACKUP_META, old_version or "")
  end

  -- Keep archives, extracted binary and rollback backup in /tmp. Overlay receives
  -- only the final active binary, avoiding a second full-size copy in /usr/bin.
  -- Known trade-off: this makes the swap non-atomic — the old binary is gone
  -- before the new one is fully in place, so a crash/power loss in this exact
  -- window leaves the router with no xray binary at all (recoverable by
  -- re-running install, or manually restoring BACKUP_FILE if it survived).
  -- We accept this risk deliberately to keep flash usage low on routers with
  -- very little free overlay space; do not "fix" it by holding both copies
  -- on the main partition at once.
  if have_old then remove_path(bin) end
  local function undo()
    remove_path(bin)
    if not have_old or engine_service.put_back(BACKUP_FILE, bin) then return "" end
    return "; the previous binary could not be restored, its copy is " .. BACKUP_FILE
  end

  local rc, out = exec_capture("cp " .. shellescape(unpacked) .. " " .. shellescape(bin) ..
    " && chmod 0755 " .. shellescape(bin))
  if rc ~= 0 then
    return false, "unable to install xray binary: " .. out .. undo()
  end

  local new_version, new_raw = current_version(bin)
  if new_version == "" then
    return false, "installed xray binary is not executable: " .. tostring(new_raw) .. undo()
  end

  return true, new_version
end

-- What the user should know about a change that was made.
local function remarks(complaint, not_running)
  return (complaint and "; the configuration was not valid before and is still rejected: " .. complaint or "") ..
    (not_running and "; it was not running before the change and still is not: " .. not_running or "")
end

local function swap_release(item, work)
  local bin = detect_xray_bin()
  local cur_version = current_version(bin)
  local change = adapted_managed(item.tag)
  local before = engine_service.state(ENGINE)
  local accepted, valid, complaint = check_new_binary(bin, work .. "/xray", change, work, before)
  if not accepted then return false, "not installed: " .. valid end
  if not stage_managed(change) then
    return false, "not installed: could not write next to " .. change.path .. ", nothing was changed"
  end
  local had_old = file_exists(bin)
  local replaced, replace_msg = replace_xray_binary(bin, work .. "/xray", cur_version)
  if not replaced then
    discard_managed(change)
    return false, replace_msg
  end
  local new_version = replace_msg
  -- Two unpacked copies of Xray are a lot of memory: free it before Xray starts.
  remove_path(work)
  local finished, finish_err = finish_change(bin, had_old and BACKUP_FILE or nil, change, valid, before)
  if not finished then
    -- The copy is the running version again, so there is nothing to roll back to.
    if had_old and exec_ok("cmp -s " .. shellescape(BACKUP_FILE) .. " " .. shellescape(bin)) then
      remove_path(BACKUP_FILE)
      remove_path(BACKUP_META)
    end
    return false, "not installed: " .. finish_err
  end
  return true, "installed " .. item.tag .. " (" .. tostring(new_version) .. ")" ..
    (change and ("; converted " .. change.path .. " for this version") or "") .. remarks(complaint, finish_err)
end

local function install_release(tag)
  local arch = uname_m()
  local asset = asset_for_arch(arch)
  if asset == "" then return false, "unsupported architecture: " .. arch end
  local items, err = releases_with_asset(asset, true)
  if not items then return false, err end
  local item = find_release(items, tag)
  if not item then return false, "release or architecture asset not found: " .. tag end

  local work = trim(command_output("mktemp -d /tmp/tproxy-manager-xray.XXXXXX"))
  if work == "" then return false, "unable to create temporary directory" end
  local archive = work .. "/" .. asset
  local dgst = archive .. ".dgst"
  local ok, dl_err = download_file(item.zip_url, archive)
  if not ok then remove_path(work); return false, dl_err end
  ok, dl_err = download_file(item.dgst_url, dgst)
  if not ok then remove_path(work); return false, dl_err end

  local expected = read_file(dgst):match("SHA2%-256=%s*([0-9a-fA-F]+)")
  expected = expected and expected:lower() or ""
  local actual = sha256_file(archive)
  if expected == "" or actual == "" or expected ~= actual then
    remove_path(work)
    return false, "SHA2-256 verification failed"
  end

  -- The official Xray release zip also bundles geoip.dat/geosite.dat,
  -- README.md and LICENSE (several MB combined) that this installer never
  -- uses — GEO databases are managed separately by the "GEO обновления" tab.
  -- Extract only the "xray" member instead of the whole archive, so those
  -- files are never written to /tmp (which may be a small RAM-backed tmpfs
  -- on constrained routers) just to be deleted a moment later.
  local rc, unzip_out = exec_capture("unzip -o " .. shellescape(archive) .. " xray -d " .. shellescape(work))
  if rc ~= 0 or not file_exists(work .. "/xray") then
    remove_path(work)
    return false, unzip_out ~= "" and unzip_out or "unable to unpack xray archive"
  end

  local changed, msg = engine_service.without_watchdog(function() return swap_release(item, work) end)
  remove_path(work)
  return changed, msg
end

local function rollback()
  if not file_exists(BACKUP_FILE) then return false, "backup is not available" end
  -- This copies a binary from /tmp over /usr/bin/xray and restarts it as root, so
  -- the store has to be verified before it is believed. Both checks matter: the
  -- directory, because a writable one lets anybody swap the file underneath us,
  -- and the file, because it is what actually gets installed. Nothing is deleted
  -- or recreated here — a store that fails the check is left alone and the
  -- rollback simply refuses, so a tampered store is reported rather than quietly
  -- replaced (and an untampered one is never destroyed).
  if not root_only(BACKUP_DIR, "d") then
    return false, "refusing to roll back: " .. BACKUP_DIR ..
      " is not a directory only root can write to"
  end
  if not trusted_file(BACKUP_FILE) then
    return false, "refusing to roll back: " .. BACKUP_FILE ..
      " is not a regular file owned by root only"
  end
  local bin = detect_xray_bin()
  local work = trim(command_output("mktemp -d /tmp/tproxy-manager-xray.XXXXXX"))
  if work == "" then return false, "unable to create temporary directory" end
  local change = adapted_managed((current_version(BACKUP_FILE)))
  local before = engine_service.state(ENGINE)
  local accepted, valid, complaint = check_new_binary(bin, BACKUP_FILE, change, work, before)
  remove_path(work)
  if not accepted then return false, "not rolled back: " .. valid end
  if not stage_managed(change) then
    return false, "not rolled back: could not write next to " .. change.path .. ", nothing was changed"
  end
  local tmp = BACKUP_DIR .. "/xray.current." .. tostring(os.time())
  if file_exists(bin) then
    local rc, out = exec_capture("cp " .. shellescape(bin) .. " " .. shellescape(tmp) ..
      " && chmod 0755 " .. shellescape(tmp))
    if rc ~= 0 then
      remove_path(tmp)
      discard_managed(change)
      return false, "unable to prepare rollback swap: " .. out
    end
    remove_path(bin)
  end
  local rc, out = exec_capture("cp " .. shellescape(BACKUP_FILE) .. " " .. shellescape(bin) ..
    " && chmod 0755 " .. shellescape(bin))
  if rc ~= 0 then
    discard_managed(change)
    if file_exists(tmp) and not engine_service.put_back(tmp, bin) then
      return false, "unable to restore backup; the current binary is kept in " .. tmp
    end
    remove_path(tmp)
    return false, "unable to restore backup"
  end
  local had_current = file_exists(tmp)
  local finished, finish_err = finish_change(bin, had_current and tmp or nil, change, valid, before)
  if not finished then
    if had_current and exec_ok("cmp -s " .. shellescape(tmp) .. " " .. shellescape(bin)) then remove_path(tmp) end
    return false, "not rolled back: " .. finish_err
  end
  if file_exists(tmp) then
    remove_path(BACKUP_FILE)
    exec_ok("mv " .. shellescape(tmp) .. " " .. shellescape(BACKUP_FILE))
    local cur_version = current_version(BACKUP_FILE)
    write_file(BACKUP_META, cur_version or "")
  end
  return true, "rollback completed" .. remarks(complaint, finish_err)
end

local mode = arg and arg[1] or "status"
if mode == "status" then
  command_status(arg and arg[2] == "--refresh")
elseif mode == "overview" then
  -- Everything the LuCI tab shows, in one run and from the cache only.
  print_items(command_status(false, true))
elseif mode == "list" then
  command_list(arg and arg[2] == "--refresh")
elseif mode == "install" then
  local tag = trim(arg and arg[2])
  if tag == "" then io.stderr:write("install requires release tag\n"); os.exit(1) end
  local ok, msg = engine_service.change(ENGINE, function() return install_release(tag) end)
  if ok then print(msg) else io.stderr:write(tostring(msg) .. "\n"); os.exit(1) end
elseif mode == "convert" then
  -- For an Xray updated outside this script, with opkg or apk.
  local function adapted() return adapted_managed((current_version(detect_xray_bin()))) end
  if not adapted() then print("nothing to convert"); os.exit(0) end
  -- An upgrade must not leave the old form behind, so a busy Watchdog does not stop it.
  local ok, msg = engine_service.without_watchdog(function()
    local change = adapted()
    if not change then return true, "nothing to convert" end
    if not save_managed(change) then return false, "unable to write " .. change.path end
    local started, why = engine_service.restart(ENGINE, engine_service.state(ENGINE))
    if not started then return false, "converted " .. change.path .. ", but " .. why end
    return true, "converted " .. change.path
  end, true)
  if ok then print(msg) else io.stderr:write(tostring(msg) .. "\n"); os.exit(1) end
elseif mode == "rollback" then
  local ok, msg = engine_service.change(ENGINE, function() return engine_service.without_watchdog(rollback) end)
  if ok then print(msg) else io.stderr:write(tostring(msg) .. "\n"); os.exit(1) end
else
  io.stderr:write("usage: tproxy-manager-xray-version.lua status|list|overview|install <tag>|rollback|convert\n")
  os.exit(1)
end
