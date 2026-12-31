-- LUA_INIT for hot-switch: the engine has taken the new server, and then something fails.
--   TPM_FAULT_LIVE  the managed file
--   TPM_FAULT       "write": Xray and sing-box: the file cannot be replaced; Mihomo, which
--                   reads the file: its API does not answer once
--                   "both": and the API is of no use for the way back either
local live, mode = os.getenv("TPM_FAULT_LIVE"), os.getenv("TPM_FAULT")
if not live or not mode then return end
local nixio = require "nixio"
local rename, execute, socket, failed = os.rename, os.execute, nixio.socket, false
os.rename = function(from, to)
  if to ~= live or failed then return rename(from, to) end
  failed = true
  if live:match("%.yaml$") then
    nixio.socket = function() if mode ~= "both" then nixio.socket = socket end end
    return rename(from, to)
  end
  if mode == "both" then
    os.execute = function(line) if line:find("old.json", 1, true) then return 1 end return execute(line) end
    nixio.connect = function() end
  end
  return nil, "no write"
end
