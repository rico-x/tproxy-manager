-- Which link of the list the working configuration of Xray was made from, for the page.
--
-- The answer comes from the Watchdog: it turns the links into configurations again and
-- compares the whole connection. That starts several processes, so the answer is kept
-- until one of the files it depends on changes. Only a hash is kept, never a link.

local fs  = require "nixio.fs"
local sys = require "luci.sys"

local M = { CACHE = "/tmp/tproxy-manager-active-link", COMMAND = "/usr/bin/tproxy-manager-watchdog.sh dpi-active" }

-- files: what the answer depends on besides the configuration. Returns nil when no link
-- gives this connection or several do.
function M.find(outbound_file, files)
  local key = {}
  for _, path in ipairs({ outbound_file, "/etc/config/tproxy-manager", unpack(files) }) do
    local st = fs.stat(path)
    key[#key + 1] = st and table.concat({ st.ino, st.size, st.mtime, st.ctime }, ".") or "-"
  end
  key = table.concat(key, " ")
  local kept_key, kept = (fs.readfile(M.CACHE) or ""):match("^([^\n]*)\n(%x*)\n$")
  if kept_key == key then return kept ~= "" and kept or nil end
  local hash = (sys.exec(M.COMMAND .. " 2>/dev/null") or ""):match("^(%x+)%s*$") or ""
  -- A new file under a name of its own, then a rename: a link left in /tmp is not followed.
  local new = sys.exec("mktemp " .. M.CACHE .. ".XXXXXX 2>/dev/null"):match("^(%S+)")
  if new and fs.writefile(new, key .. "\n" .. hash .. "\n") then fs.rename(new, M.CACHE) end
  return hash ~= "" and hash or nil
end

return M
