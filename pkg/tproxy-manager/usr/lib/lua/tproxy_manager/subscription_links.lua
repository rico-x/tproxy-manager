-- The links file belongs to the user: a synchronisation with the subscriptions touches only
-- the lines that it has added itself. Every other line stays as it is, byte for byte, a
-- second copy of a link and a copy of a link that some subscription brings too.
--
-- Which lines are ours is kept in the subscription database, links[hash].managed:
--   a number   the line is in the file, exactly the link and nothing else; the number stands
--              for the line above it and for its place among equal lines, see place()
--   true       it is there, where exactly is not known yet
--   false      there is no line of ours
--   absent     the link was written by a version that did not keep this. Such a version left
--              nothing but links in the file, one line for each, so the line of a link in
--              use is ours. A line of an excluded link was added by the user later.
-- links[hash].copies is how many equal lines there were with ours, when there was more than
-- one: with fewer of them now, ours may be the one that is gone.
-- An equal address alone does not make a line ours: whoever changes the file through the
-- page records what became of our lines, see record(), and after a change from outside a
-- line that is not where it was left is the user's. A line too many is better than a lost one.
local proxy_links = require "tproxy_manager.proxy_links"

local M = {}

-- The lines of a text and their ends; put together again they are the same bytes.
function M.split(text)
  local lines, ends, at = {}, {}, 1
  while at <= #text do
    local stop = text:find("\n", at, true)
    local line, ending = text:sub(at, (stop or #text + 1) - 1), stop and "\n" or ""
    if stop and line:sub(-1) == "\r" then line, ending = line:sub(1, -2), "\r\n" end
    local n = #lines + 1
    lines[n], ends[n] = line, ending
    at = (stop or #text) + 1
  end
  return lines, ends
end

local function known(item)
  return type(item) == "table" and type(item.sources) == "table" and (item.raw_link or "") ~= ""
end

-- Some source of the link is not excluded.
function M.in_use(db, hash)
  local item = db.links[hash]
  if not known(item) then return false end
  for key in pairs(item.sources) do
    if not db.excluded[key .. "|" .. hash] then return true end
  end
  return false
end

-- Has to be called before the sources or the exclusions of a link change: what an older
-- version has left is judged by what they were when it wrote the file.
function M.settle(db, hash)
  local item = db.links[hash]
  if known(item) and item.managed == nil then item.managed = M.in_use(db, hash) end
end

-- The source does not bring the link any more. A link without sources stays in the
-- database until its line is out of the file, see sync().
function M.detach(db, key, hash)
  local item = db.links[hash]
  if not known(item) or not item.sources[key] then return end
  M.settle(db, hash)
  item.sources[key], db.excluded[key .. "|" .. hash] = nil, nil
end

-- Stands for a line, all of it: links of one server often differ in a few bytes only.
local BASE, NTH = 1000003, 2000
local function mark(line)
  if not line then return 0 end
  local n = #line
  for i = 1, #line, 4 do
    local a, b, c, d = line:byte(i, i + 3)
    n = (n * 923521 + a * 29791 + (b or 0) * 961 + (c or 0) * 31 + (d or 0)) % BASE
  end
  return n + 1
end

-- The number for the line `n`, the `nth` of equal ones. It fits into 32 bits, the JSON
-- library of a 32-bit router has no more.
local function place(lines, n, nth) return math.min(nth, NTH) * (BASE + 1) + mark(lines[n - 1]) end

-- The same as build 26.12.29 has left it: the length and the end of the line above only.
local function old_mark(line)
  local n = line and #line or -1
  for i = math.max(1, n - 23), n do n = (n * 31 + line:byte(i)) % BASE end
  return n
end

-- { [line] = { its numbers } } for the lines of the text.
local function places(lines)
  local out = {}
  for n, line in ipairs(lines) do
    local same = out[line]
    if same then same[#same + 1] = n else out[line] = { n } end
  end
  return out
end

-- The one of equal lines that was left at this place; nil when that cannot be told.
local function find(lines, same, managed)
  if managed == true then return same[1] end
  if type(managed) ~= "number" then return nil end
  local nth, above, what = math.floor(managed / (BASE + 1)), managed % (BASE + 1), mark
  if nth < 1 then nth, above, what = NTH, managed, old_mark end
  if nth < NTH and same[nth] and what(lines[same[nth] - 1]) == above then return same[nth] end
  local found
  for __, n in ipairs(same) do
    if what(lines[n - 1]) == above then
      if found then return nil end
      found = n
    end
  end
  return found
end

-- { [number of a line] = hash } for the lines that belong to subscriptions.
function M.owned(db, lines)
  local at, owned = nil, {}
  for hash, item in pairs(db.links or {}) do
    local managed = known(item) and item.managed
    if managed == nil then managed = M.in_use(db, hash) end
    if managed then
      at = at or places(lines)
      local same = at[item.raw_link] or {}
      local n = #same >= (tonumber(item.copies) or 1) and find(lines, same, managed)
      if n then owned[n] = hash end
    end
  end
  return owned
end

-- Writes down where our lines are now. Returns whether the database has changed.
function M.record(db, lines, owned)
  local at, here, changed = places(lines), {}, false
  for n, hash in pairs(owned) do here[hash] = n end
  for hash, item in pairs(db.links or {}) do
    if known(item) then
      local n, managed, copies = here[hash], false, nil
      if n then
        local equal = at[lines[n]]
        for nth, same in ipairs(equal) do
          if same == n then managed = place(lines, n, nth) end
        end
        if #equal > 1 then copies = #equal end
      end
      if item.managed ~= managed or item.copies ~= copies then
        item.managed, item.copies, changed = managed, copies, true
      end
    end
  end
  return changed
end

-- The lines with something in them and where each is. An empty line, one more or one less,
-- says nothing about the links around it.
local function written(lines)
  local out, at = {}, {}
  for n, line in ipairs(lines) do
    if line:find("%S") then out[#out + 1] = line; at[#out] = n end
  end
  return out, at
end

-- What the text editor does to our lines: `old` lines with their owners became `new` ones.
-- A line that is there once before and after is the same one, moved or not. Of equal lines
-- ours is still there only when the shortest way from the old text to the new one cannot do
-- without it: if one of two equal blocks is deleted, either may be the one that is left, and
-- then it is the one of the user.
local MAX_CELLS, WORTH = 100000, 16384
function M.follow(old, owned, new)
  local was_at, is_at, mine = nil, nil, {}
  old, was_at = written(old)
  new, is_at = written(new)
  local was, is, out, open = places(old), places(new), {}, {}
  local function single(line) return #was[line] == 1 and is[line] ~= nil and #is[line] == 1 end
  for n, line in ipairs(old) do
    mine[n] = owned[was_at[n]]
    if mine[n] and is[line] then
      if single(line) then out[is_at[is[line][1]]] = mine[n] else open[line] = n end
    end
  end
  if not next(open) then return out end

  local first, a, b = 1, #old, #new
  while first <= a and first <= b and old[first] == new[first] do first = first + 1 end
  while a >= first and b >= first and old[a] == new[b] do a, b = a - 1, b - 1 end
  -- The lines before and after the change are the same ones as far as a line that is there
  -- once stands between them and the change. Without it they may be copies of each other.
  local top, shift, less, more = first, b - a, a - first + 1, b - first + 1
  while top > 1 and not single(old[top - 1]) do top = top - 1 end
  while a < #old and not single(old[a + 1]) do a = a + 1 end
  b = a + shift

  local to, taken, sure = {}, {}, {}
  local function pair(i, k) to[i], taken[k] = k, true end
  for i = 1, top - 1 do pair(i, i); sure[i] = true end
  for i = a + 1, #old do pair(i, i + shift); sure[i] = true end
  local rows, cols = a - top + 1, b - top + 1
  if less == 0 and more == 0 then
    for i = top, a do pair(i, i); sure[i] = true end
  elseif rows * math.min(cols, less + more + 1) <= MAX_CELLS then
    -- The longest common part, from every place to the end. A line of ours counts a little
    -- less than an equal one. No best way leaves the band of less + more places.
    local function worth(i) return open[old[top + i - 1]] == top + i - 1 and WORTH - 1 or WORTH end
    local function equal(i, k) return old[top + i - 1] == new[top + k - 1] end
    local best = { [rows + 1] = {} }
    for i = rows, 1, -1 do
      local row, below, w = {}, best[i + 1], worth(i)
      for k = math.min(cols, i + more), math.max(1, i - less), -1 do
        local v = math.max(below[k] or 0, row[k + 1] or 0)
        if equal(i, k) then v = math.max(v, (below[k + 1] or 0) + w) end
        row[k] = v
      end
      best[i] = row
    end
    local i, k = 1, 1
    while i <= rows and k <= cols do
      local v, below = best[i][k], best[i + 1]
      if equal(i, k) and v == (below[k + 1] or 0) + worth(i) then
        pair(top + i - 1, top + k - 1); i, k = i + 1, k + 1
      elseif v == (below[k] or 0) then i = i + 1
      else k = k + 1 end
    end
    -- The same from the beginning, to see for each of ours how long it is without that line.
    local length, above = math.ceil((best[1][1] or 0) / WORTH), {}
    for i = 1, rows do
      local n, row, w = top + i - 1, {}, worth(i)
      if open[old[n]] == n then
        local without = 0
        for k = math.max(0, i - 1 - less), math.min(cols, i + more) do
          without = math.max(without, (above[k] or 0) + (best[i + 1][k + 1] or 0))
        end
        sure[n] = math.ceil(without / WORTH) < length
      end
      for k = math.max(1, i - less), math.min(cols, i + more) do
        local v = math.max(above[k] or 0, row[k - 1] or 0)
        if equal(i, k) then v = math.max(v, (above[k - 1] or 0) + w) end
        row[k] = v
      end
      above = row
    end
  else
    for k = top, b do taken[k] = true end
  end

  for line, n in pairs(open) do
    local k = to[n]
    if not sure[n] then
      if #is[line] < #was[line] then k = nil
      elseif not k then
        -- Not one of them is missing: ours has moved, if there is one place it could move to.
        local free = {}
        for __, m in ipairs(is[line]) do if not taken[m] then free[#free + 1] = m end end
        if #free == 1 then k = free[1] end
      end
    end
    if k then out[is_at[k]] = mine[n] end
  end
  return out
end

-- What the file has to be for this database. Returns the text, the same one when nothing
-- changes, and whether the database has changed.
function M.sync(db, text, now)
  local lines, ends = M.split(text)
  local owned = M.owned(db, lines)
  local here, users = {}, nil
  for n, hash in pairs(owned) do here[hash] = n end

  local add, drop = {}, false
  for hash, item in pairs(db.links) do
    if known(item) then
      if not M.in_use(db, hash) then
        drop = drop or here[hash] ~= nil
      elseif not here[hash] then
        if not users then
          users = {}
          for n, line in ipairs(lines) do
            if not owned[n] then users[line] = true; users[(proxy_links.split_link_comment(line))] = true end
          end
        end
        -- The user has it in the list already.
        if not users[item.raw_link] then add[#add + 1] = hash end
      end
    end
  end

  if drop or #add > 0 then
    local open, ending = #lines > 0 and ends[#lines] == "", "\n"
    for n = #lines, 1, -1 do
      if ends[n] ~= "" then ending = ends[n]; break end
    end
    local new, new_ends = {}, {}
    here = {}
    local function put(line, e, hash)
      local n = #new + 1
      new[n], new_ends[n] = line, e
      if hash then here[hash] = n end
    end
    for n, line in ipairs(lines) do
      if not owned[n] or M.in_use(db, owned[n]) then put(line, ends[n], owned[n]) end
    end
    table.sort(add)
    for __, hash in ipairs(add) do put(db.links[hash].raw_link, ending, hash) end
    -- Whether the last line has an end is a property of the file, not of that line.
    local out = {}
    for n, line in ipairs(new) do
      local e = new_ends[n]
      if n == #new and open then e = "" elseif e == "" then e = ending end
      out[n] = line .. e
    end
    lines, text = new, table.concat(out)
  end

  local gone = false
  for hash, item in pairs(db.links) do
    if known(item) and next(item.sources) == nil then
      db.links[hash], db.removed[hash], gone = nil, now, true
    end
  end
  owned = {}
  for hash, n in pairs(here) do if db.links[hash] then owned[n] = hash end end
  local moved = M.record(db, lines, owned)
  return text, gone or moved
end

return M
