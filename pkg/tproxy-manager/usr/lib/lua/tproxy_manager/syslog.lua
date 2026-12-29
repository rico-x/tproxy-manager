-- The tail of the system log for the block at the bottom of the tabs. Limited in
-- lines and in bytes: one line of a service may be very long.

local sys = require "luci.sys"
local _ = require "luci.model.cbi.tproxy_manager.i18n"

local M = { LINES = 200, BYTES = 65536 }

-- { text, message, ok }: an unreadable log is told from an empty one.
function M.read()
  local out = sys.exec(string.format("logread -l %d 2>/dev/null; printf '\n%%s' \"$?\"", M.LINES)) or ""
  local text, rc = out:match("^(.*)\n(%d+)$")
  if rc ~= "0" then return { text = "", ok = false, message = _("Failed to read the log. Try again.") } end
  text = text:gsub("%s+$", "")
  if text == "" then return { text = "", ok = true, message = _("(no log lines)") } end
  if #text > M.BYTES then
    -- From the start of a line, so that no character is cut in two.
    text = text:sub(-M.BYTES):gsub("^[^\n]*\n", "", 1)
  end
  return { text = text, ok = true, message = "" }
end

-- Restarting the service is what drops the ring buffer.
function M.clear()
  return sys.call("/etc/init.d/log restart >/dev/null 2>&1") == 0
end

return M
