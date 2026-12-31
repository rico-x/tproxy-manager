-- What the user has learned about resources: which profile a check has proved for which one,
-- and which recommendations are not to be shown. A small file of its own, written only when
-- the user does something; it changes no rule.
--
-- A success says something about one resource, on one line, with one version of the profile
-- and of zapret2. For anything else it is only a reason to try that profile earlier.

local fs = require "nixio.fs"
local jsonc = require "luci.jsonc"
local utils = require "luci.model.cbi.tproxy_manager.utils"

local M = {}
M.PATH = os.getenv("TPM_RESOURCES_NOTES") or "/etc/tproxy-manager/resources-notes.json"
M.LIMIT = 100

function M.load()
  local t = jsonc.parse(utils.read_file(M.PATH))
  local out = { known = {}, hidden = {} }
  if type(t) ~= "table" then return out end
  for _, k in ipairs(type(t.known) == "table" and t.known or {}) do
    if type(k) == "table" and type(k.name) == "string" and type(k.args) == "string" then out.known[#out.known + 1] = k end
  end
  for _, h in ipairs(type(t.hidden) == "table" and t.hidden or {}) do if type(h) == "string" then out.hidden[#out.hidden + 1] = h end end
  return out
end
function M.save(t)
  if #t.known + #t.hidden == 0 then
    if fs.lstat(M.PATH) then fs.remove(M.PATH) end
    return true
  end
  return utils.secure_write(M.PATH, jsonc.stringify({ known = #t.known > 0 and t.known or nil, hidden = #t.hidden > 0 and t.hidden or nil }) .. "\n")
end

-- one: { name, args, family, proto, line, program, at }
function M.remember(one)
  local t = M.load()
  for i = #t.known, 1, -1 do
    local k = t.known[i]
    if k.name == one.name and k.args == one.args and k.family == one.family and k.line == one.line then table.remove(t.known, i) end
  end
  table.insert(t.known, 1, one)
  while #t.known > M.LIMIT do table.remove(t.known) end
  return M.save(t)
end
function M.hide(name, on)
  local t = M.load()
  for i = #t.hidden, 1, -1 do if t.hidden[i] == name then table.remove(t.hidden, i) end end
  if on then
    table.insert(t.hidden, 1, name)
    while #t.hidden > M.LIMIT do table.remove(t.hidden) end
  end
  return M.save(t)
end

-- Profiles in the order they are worth trying for a resource: a success with it, then with
-- the most other resources, then as they stand.
function M.order(profiles, known, name)
  local score, out = {}, {}
  for i, p in ipairs(profiles) do
    local own, others, seen = false, 0, {}
    for _, k in ipairs(known) do
      if k.args == p.args then
        if k.name == name then own = true elseif not seen[k.name] then seen[k.name] = true; others = others + 1 end
      end
    end
    if p.tcp then
      out[#out + 1] = p.id
      score[p.id] = { own and 1 or 0, others, -i }
    end
  end
  table.sort(out, function(a, b) for i = 1, 3 do if score[a][i] ~= score[b][i] then return score[a][i] > score[b][i] end end return false end)
  return out
end

return M
