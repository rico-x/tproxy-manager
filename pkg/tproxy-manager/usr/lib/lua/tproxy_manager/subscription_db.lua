-- The database of subscriptions, read in the same way by the command line and by LuCI.
-- Whoever reads it writes it back later, so a file that cannot be read or understood is an
-- error and never an empty database: that would be written over the subscriptions.

local fs    = require "nixio.fs"
local jsonc = require "luci.jsonc"

local M = {}

local TABLES = { "subscriptions", "links", "excluded", "removed" }

function M.normalize(db)
  if type(db) ~= "table" then db = {} end
  db.version = tonumber(db.version) or 1
  db.next_id = tonumber(db.next_id) or 1
  for _, name in ipairs(TABLES) do
    if type(db[name]) ~= "table" then db[name] = {} end
  end
  return db
end

-- The database, or nil and "unreadable" or "damaged". Only a file that is not there, as
-- before the first subscription, gives an empty one.
function M.load(path)
  path = tostring(path or "")
  if path == "" then return nil, "unreadable" end
  local there, code = fs.lstat(path)
  if not there then
    if code == 2 then return M.normalize(nil) end -- ENOENT; any other answer says nothing
    return nil, "unreadable"
  end
  local raw = fs.stat(path, "type") == "reg" and fs.readfile(path)
  if not raw then return nil, "unreadable" end
  local ok, db = pcall(jsonc.parse, raw)
  if not ok or type(db) ~= "table" or #db > 0 then return nil, "damaged" end
  for _, name in ipairs(TABLES) do
    if db[name] ~= nil and type(db[name]) ~= "table" then return nil, "damaged" end
  end
  return M.normalize(db)
end

return M
