-- Progress of the full link check for the Watchdog tab. The checker writes one
-- line of counters to tmpfs, "total done ok failed unsupported now", and removes
-- the file when it is through.
local M = {}

M.PROGRESS_FILE = "/tmp/tproxy-manager-watchdog-scan.progress"
M.LOCK_PID_FILE = "/tmp/tproxy-manager-watchdog-scan.lock/pid"
M.STATE_FILE = "/tmp/tproxy-manager-watchdog.state"

-- readfile(path) returns the contents or nil.
function M.read(readfile)
  local state = "\n" .. (readfile(M.STATE_FILE) or "")
  local function last(key) return state:match("\nLAST_LINK_SCAN_" .. key .. "=([^\n]*)") or "" end
  local out = {
    state = "idle", total = 0, done = 0, ok = 0, failed = 0, unsupported = 0, now = 0, queued = 0,
    last_ts = last("TS"), last_human = last("HUMAN"), last_status = last("STATUS"),
    last_alive = tonumber(last("ALIVE")) or 0, last_total = tonumber(last("TOTAL")) or 0,
  }
  local line = readfile(M.PROGRESS_FILE)
  if not line then return out end

  -- A check killed halfway leaves the file behind, so the lock owner decides.
  local pid = (readfile(M.LOCK_PID_FILE) or ""):match("^%d+")
  local cmdline = pid and readfile("/proc/" .. pid .. "/cmdline") or ""
  out.state = cmdline:find("tproxy-manager-watchdog", 1, true) and "running" or "interrupted"

  -- The line is rewritten in place: a read in between sees an empty file.
  local total, done, ok, failed, unsupported, now = line:match("^(%d+) (%d+) (%d+) (%d+) (%d+) (%d+)")
  if total then
    out.total, out.done, out.ok = tonumber(total), tonumber(done), tonumber(ok)
    out.failed, out.unsupported, out.now = tonumber(failed), tonumber(unsupported), tonumber(now)
    out.queued = math.max(0, out.total - out.done - out.now)
  end
  return out
end

-- What the page shows and the poll replaces; _ translates.
function M.html(p, _)
  local function pair(label, value, cls)
    return string.format("<span%s>%s: <strong>%d</strong></span>", cls and (" class='" .. cls .. "'") or "", label, value)
  end
  if p.state == "interrupted" then
    return "<span class='bad'>" ..
      string.format(_("The full link check was interrupted: %d of %d checked."), p.done, p.total) .. "</span>"
  end
  if p.state == "idle" then
    if p.last_status == "" or p.last_status == "-" or p.last_status == "OK" then return "" end
    return "<span class='bad'>" .. _("The last full link check failed, see the Watchdog log.") .. "</span>"
  end
  if p.total == 0 then return "<strong>" .. _("Full link check: preparing the list") .. "</strong>" end
  local parts = {
    string.format("<progress max='%d' value='%d'></progress>", p.total, p.done),
    "<strong>" .. string.format(_("Full link check: %d of %d checked"), p.done, p.total) .. "</strong>",
    pair(_("Being checked"), p.now), pair(_("Queued"), p.queued),
    pair("OK", p.ok, "ok"), pair(_("Error"), p.failed, "bad"),
  }
  if p.unsupported > 0 then parts[#parts + 1] = pair(_("Unsupported"), p.unsupported, "warn") end
  return table.concat(parts, " ")
end

-- Words for the codes kept in the state file; an unknown code is shown as it is.
function M.status_text(code, _)
  local text = {
    FAIL = _("no answer through the proxy"),
    WAN_DOWN = _("the router has no internet access"),
    ROTATED = _("switched to another link"),
    ROTATE_FAILED = _("no working link found"),
    REAPPLIED = _("no other link works, the same one was applied again"),
    RECOVERY_FAILED = _("the change failed, and the previous server does not answer"),
    APPLIED = _("link applied"),
    APPLIED_UNVERIFIED = _("link applied, but the proxy does not answer"),
    BATCH_FAILED = _("the check failed"),
  }
  return text[code] or code
end

function M.result(p, _)
  return string.format("%s (%d/%d)", p.last_status ~= "" and M.status_text(p.last_status, _) or "-", p.last_alive, p.last_total)
end

return M
