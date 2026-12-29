-- Strategies of nfqws2 that made a link work, and which link uses which one. The file
-- keeps both, one record per line, fields separated by tabs:
--   strategy  <time of the last success>  <hash of a link,...>  <options>
--   link      <hash>  <options>
-- Options come from the page, the command line or a backup and end up in the command line
-- of a program run by root, so every one of them passes M.check() on the way in and out.

local M = {}

M.FILE = os.getenv("TPM_DPI_STORE") or "/etc/tproxy-manager/dpi-strategies"
local KEEP = 50

-- Functions of zapret-antidpi.lua that change what is sent. The rest needs packets of
-- the server, which the handler does not get, or runs Lua text.
local FUNCTIONS = {}
for name in ([[fake multisplit multidisorder multidisorder_legacy hostfakesplit fakedsplit fakeddisorder
  tcpseg syndata send pktmod rst wssize tls_client_hello_clone]]):gmatch("%S+") do FUNCTIONS[name] = true end

-- The options in the form they are kept, or nil and a reason. What only chooses the
-- connection is dropped: that is the business of the rules of this package.
function M.check(text)
  text = tostring(text or ""):gsub("\\%s*\n", " ")
  if #text > 1500 then return nil, "strategy_long" end
  local out, acts = {}, false
  for token in text:gmatch("%S+") do
    local name, value = token:match("^%-%-([%w%-]+)=([%w%-_=:,.+#@/<|%%]+)$")
    if not name then return nil, "strategy_text" end
    if name == "lua-desync" then
      if not FUNCTIONS[value:match("^[^:]*")] then return nil, "strategy_function" end
      if value:find("autottl", 1, true) then return nil, "strategy_function" end
      if value:find("fwmark", 1, true) then return nil, "strategy_option" end
      acts = true
    elseif name == "blob" then
      local source = value:match("^[%w_]+:(.+)$") or ""
      local file = source:match("^%+?%d*@(/opt/zapret2/files/.+)$")
      if not source:match("^0x%x+$") and (not file or file:find("..", 1, true)) then return nil, "strategy_option" end
    elseif name == "filter-tcp" or name == "filter-l7" or name == "filter-l3" then
      token = nil
    elseif name ~= "payload" and name ~= "out-range" then
      return nil, "strategy_option"
    end
    if token then out[#out + 1] = token end
  end
  if not acts then return nil, "strategy_empty" end
  return table.concat(out, " ")
end

-- For the test: every action marks what it sends, which proves that it worked.
function M.with_hit(args)
  return (args:gsub("%-%-lua%-desync=%S+", "%0:fwmark=@HIT@"))
end

function M.load(path)
  local store = { list = {}, links = {} }
  local fh = io.open(path or M.FILE)
  if not fh then return store end
  for line in fh:lines() do
    local kind, rest = line:match("^(%a+)\t(.*)$")
    if kind == "strategy" then
      local last, links, args = rest:match("^(%d+)\t([%x,]*)\t(.+)$")
      args = args and M.check(args)
      if args then
        local item = { args = args, last = tonumber(last), links = {}, count = 0 }
        for hash in links:gmatch("%x+") do
          if #hash == 32 and not item.links[hash] then item.links[hash] = true; item.count = item.count + 1 end
        end
        store.list[#store.list + 1] = item
      end
    elseif kind == "link" then
      local hash, args = rest:match("^(%x+)\t(.+)$")
      args = args and #hash == 32 and M.check(args)
      if args then store.links[hash] = args end
    end
  end
  fh:close()
  -- What worked for more links goes first, then what worked later.
  table.sort(store.list, function(a, b)
    if a.count ~= b.count then return a.count > b.count end
    if a.last ~= b.last then return a.last > b.last end
    return a.args < b.args
  end)
  return store
end

function M.save(store, path)
  path = path or M.FILE
  local out = {}
  for i, item in ipairs(store.list) do
    if i > KEEP then break end
    local hashes = {}
    for hash in pairs(item.links) do hashes[#hashes + 1] = hash end
    table.sort(hashes)
    out[#out + 1] = table.concat({ "strategy", item.last, table.concat(hashes, ","), item.args }, "\t")
  end
  local links = {}
  for hash, args in pairs(store.links) do links[#links + 1] = "link\t" .. hash .. "\t" .. args end
  table.sort(links)
  for _, line in ipairs(links) do out[#out + 1] = line end
  local fh = io.open(path .. ".new", "w")
  local ok = fh and fh:write(table.concat(out, "\n"), #out > 0 and "\n" or "")
  if fh then ok = fh:close() and ok end
  ok = ok and os.rename(path .. ".new", path)
  if not ok then os.remove(path .. ".new") end
  return ok and true or false
end

--------------------------------------------------------------------------
-- Command line of dpi_lane.sh: every change under a lock of the caller
--------------------------------------------------------------------------

local COMMANDS = {}

function COMMANDS.check(text)
  local args, why = M.check(text)
  return args and 0 or 1, args or why
end

function COMMANDS.hit(text) return 0, M.with_hit(text) end

function COMMANDS.of(hash)
  local args = M.load().links[hash]
  return args and 0 or 1, args
end

-- "<hash> <options>" of every link that has a strategy.
function COMMANDS.links()
  for hash, args in pairs(M.load().links) do print(hash .. "\t" .. args) end
  return 0
end

function COMMANDS.list()
  for _, item in ipairs(M.load().list) do print(item.count .. "\t" .. item.args) end
  return 0
end

-- It worked for this link.
function COMMANDS.remember(hash, text)
  local args = M.check((text:gsub(":fwmark=@HIT@", "")))
  if not args then return 1 end
  local store, found = M.load(), nil
  for _, item in ipairs(store.list) do if item.args == args then found = item end end
  if not found then
    found = { args = args, links = {} }
    table.insert(store.list, 1, found)
  end
  found.last, found.links[hash] = os.time(), true
  return M.save(store) and 0 or 1
end

function COMMANDS.forget(text)
  local store = M.load()
  for i = #store.list, 1, -1 do if store.list[i].args == text then table.remove(store.list, i) end end
  return M.save(store) and 0 or 1
end

-- use <hash> [options]: without options the link goes back to working by itself.
function COMMANDS.use(hash, args)
  local store = M.load()
  store.links[hash] = args and M.check(args) or nil
  return M.save(store) and 0 or 1
end

-- The link was edited, and its hash with it. With an equal link left in the list both keep
-- the strategy.
function COMMANDS.move(from, to, copy)
  local store = M.load()
  if not store.links[from] or from == to then return 0 end
  store.links[to] = store.links[from]
  if copy ~= "copy" then store.links[from] = nil end
  return M.save(store) and 0 or 1
end

function M.main(args)
  local command = COMMANDS[args[1] or ""]
  if not command then return 2 end
  local rc, text = command(unpack(args, 2))
  if text and text ~= "" then print(text) end
  return rc
end

return M
