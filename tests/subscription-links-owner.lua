-- SYNC-17 ... SYNC-21: which equal line belongs to a subscription, when the user changes the
-- list between two synchronisations. A model that keeps the owner beside every line says what
-- the file has to be; the code under test sees only the text and the database.
local MODULES = os.getenv("TPM_STAGE_MODULES") or "/usr/lib/lua/luci/model/cbi/tproxy_manager/modules"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-72s PASS", name))
  else fail = fail + 1; print(string.format("  %-72s FAIL  <- got %q, want %q", name, tostring(got), tostring(want))) end
end
package.loaded["luci.dispatcher"] = package.loaded["luci.dispatcher"] or { build_url = function() return "/" end }
local S = require "tproxy_manager.subscription_links"
local J = require "luci.jsonc"
local H = assert(loadfile(MODULES .. "/watchdog_helpers.lua"))()
local FILE = os.tmpname()

-- A new table each time: the JSON library writes a table that is there twice only once.
local function src() return { ["happ:1"] = { type = "happ", id = 1 } } end
local function name(l) return "h" .. l end
local function base() return { links = {}, excluded = {}, removed = {} } end
-- The database goes through JSON between two actions, as on the router.
local function stored(db) return J.parse(J.stringify(db)) end
-- An update of the subscription: it brings `links` and nothing else.
local function bring(db, text, links)
  db = stored(db); db.excluded, db.removed = db.excluded or {}, db.removed or {}
  local has = {}
  for l in links:gmatch("%S+") do has[name(l)] = l end
  for hash in pairs(db.links) do if not has[hash] then S.detach(db, "happ:1", hash) end end
  for hash, l in pairs(has) do
    db.links[hash] = db.links[hash] or { raw_link = l, sources = {}, managed = false }
    S.settle(db, hash); db.links[hash].sources["happ:1"] = src()["happ:1"]
  end
  return db, (S.sync(db, text, 1))
end
local function lines(s) return (s:gsub("%S+", "%0\n"):gsub("\n +", "\n")) end
local function flat(s) return (s:gsub("\n$", ""):gsub("\n", " ")) end
local function editor(db, old, new)
  db = stored(db); local a, b = S.split(old), S.split(new)
  S.record(db, b, S.follow(a, S.owned(db, a), b)); return db, new
end

print("== THE TEXT EDITOR ==")
-- before; the owner of every line; after; what an update that brings Z instead of A leaves.
for __, c in ipairs({
  { "X A", "us", "X", "X Z", "deleted" }, { "X A", "us", "A X", "X Z", "moved" }, { "X A", "us", "X Y A", "X Y Z", "a line above it" },
  { "X A", "us", "X A Y", "X Y Z", "a line below it" }, { "A X A", "uus", "A W A", "A W Z", "the line between is edited" }, { "A X A", "sus", "A W A", "W A Z", "the same, ours is the first", "suu" },
  { "A X A", "uus", "A A", "A Z", "the line between is deleted" }, { "A X A Y", "uusu", "X A Y", "X Y Z", "the copy of the user is deleted" }, { "A X A Y", "uusu", "A X Y", "A X Y Z", "ours is deleted" },
  { "X A A Y", "usuu", "X A Y", "X A Y Z", "one of two neighbours is deleted: the user keeps one" }, { "X A X A", "usuu", "X A", "X A Z", "one of two equal pairs is deleted" },
  { "X A", "us", "X A A Y A", "X A Y A Z", "copies are written" }, { "X A", "us", "A X A Y", "A X Y Z", "a copy is written above" }, { "A X A", "uus", "Q A W E A R", "Q A W E R Z", "lines everywhere" },
  { "A Y A X", "suuu", "A X A Y", "A X Y Z", "two blocks change places, ours goes with its block" },
  { "A X Y A", "uuus", "A X A Y", "A X Y Z", "ours is moved up, a copy stays" }, { "X A", "us", "P Q R", "P Q R Z", "another list" }, { "X A", "us", "", "Z", "everything is deleted" },
  { "X A Y A Y", "usuuu", "X A Y", "X A Y Z", "one of two equal blocks is deleted" }, { "X A Y A Y", "uuusu", "X A Y", "X A Y Z", "the same, ours is the second" },
  { "X A Y A Y W", "usuuuu", "X A Y W", "X A Y W Z", "equal blocks above another line" }, { "X A Y A Y A Y", "usuuuuu", "X A Y A Y", "X A Y A Y Z", "one of three equal blocks" },
  { "X A Y A V", "usuuu", "X A V", "X A V Z", "from ours to its copy" }, { "X A Y A V", "usuuu", "X A Y V", "X Y V Z", "the copy alone is deleted" }, { "X A Y A V", "usuuu", "X Y A V", "X Y A V Z", "ours alone is deleted" },
  { "X A Y A Y W", "usuuuu", "X A Y Q", "X A Y Q Z", "a block is deleted, another line is edited" }, { "X A Y A Y", "usuuu", "X A Y A W", "X Y A W Z", "both are left, a line is edited" },
}) do
  local db, old = base(), lines(c[1]); local n, owners = 0, c[6] or c[2]
  db.links.hA = { raw_link = "A", sources = src(), managed = true }
  local l, owned = S.split(old), {}
  for o in owners:gmatch(".") do n = n + 1; if o == "s" then owned[n] = "hA" end end
  S.record(db, l, owned)
  local text; db, text = editor(db, old, lines(c[3])); db, text = bring(db, text, "Z")
  t(c[5] .. ": " .. c[1] .. " -> " .. c[3], flat(text), c[4])
end
-- Empty lines, spaces and line ends say nothing about which of equal lines has been left.
for __, c in ipairs({
  { "X\nA\n\nA\n\n", 2, "X\nA\n\n", "X\nA\n\nZ\n", "with an empty line in them" }, { "X\nA\n\nA\n\n", 2, "X\nA\n\n\n", "X\nA\n\n\nZ\n", "and one more is written" }, { "X\nA\n\n\nA\n \n\n", 2, "X\nA\n \n\n", "X\nA\n \n\nZ\n", "with two and a space" },
  { "\nA\n\nA\n", 2, "\nA\n", "\nA\nZ\n", "nothing but empty lines" }, { "X\r\nA\r\n\r\nA\r\n\r\n", 2, "X\r\nA\r\n\r\n", "X\r\nA\r\n\r\nZ\r\n", "CRLF" }, { "X\nA\n\nY\n", 2, "X\n\nA\nY\n\n", "X\n\nY\n\nZ\n", "one line, empty lines are moved around it" },
}) do
  local db = base(); db.links.hA = { raw_link = "A", sources = src() }; S.record(db, (S.split(c[1])), { [c[2]] = "hA" })
  local text; db, text = editor(db, c[1], c[3]); db, text = bring(db, text, "Z"); t("equal blocks, " .. c[5], text, c[4])
end
do -- Two links of subscriptions: each of them may be the one that was deleted, but not both.
  local db, old = base(), lines("A B A B"); for l, n in pairs({ A = 1, B = 4 }) do db.links["h" .. l] = { raw_link = l, sources = src() }; S.record(db, (S.split(old)), n == 1 and { [1] = "hA" } or { [1] = "hA", [4] = "hB" }) end
  local text; db, text = editor(db, old, lines("A B")); db, text = bring(db, text, "Z"); t("two links in equal blocks: both are kept", flat(text), "A B Z")
end
do
  local db, text = bring(base(), "X\n", "A"); db, text = editor(db, text, "X\n"); db, text = bring(db, text, "A")
  t("a deleted line of an active subscription comes back", flat(text), "X A")
  local big = {}; for i = 1, 1500 do big[i] = "L" .. i end
  db, text = bring(base(), "A\n" .. table.concat(big, "\n") .. "\n", ""); db = base()
  db.links.hA = { raw_link = "A", sources = src() }; local old = text .. "A\n"; S.record(db, (S.split(old)), { [1502] = "hA" })
  table.sort(big); local at = os.clock(); local new = "A\n" .. table.concat(big, "\n") .. "\nA\n"; db, text = editor(db, old, new)
  local spent = os.clock() - at; db, text = bring(db, text, ""); local __, left = ("\n" .. text):gsub("\nA%f[\n]", "")
  t("1500 lines in another order: a copy of the user is left", left >= 1, true); t("and it does not take long", spent < 2 or spent, true)
end

do -- A list that is there twice: no line is there once, so all of it is compared.
  local half = {}; for i = 1, 300 do half[i] = "L" .. i end
  local once = table.concat(half, "\n") .. "\n"; local old, db, l, owned = once .. once, base(), nil, {}; l = S.split(old)
  for i = 1, 300 do db.links["hL" .. i] = { raw_link = "L" .. i, sources = src() }; owned[i] = "hL" .. i end; S.record(db, l, owned)
  local at, text = os.clock(), nil; local d = editor(db, old, once .. "# mine\n" .. once); local spent = os.clock() - at; d, text = bring(d, once .. "# mine\n" .. once, "Z")
  t("300 links twice, a line is written between: the copies stay", text == "# mine\n" .. once .. "Z\n", true); t("and it does not take long", spent < 2 or spent, true)
  d = editor(db, old, once); d, text = bring(d, once, "Z"); t("one of the two lists is deleted: the other one stays", text == once .. "Z\n", true)
end

print("== CHANGED PAST THE PAGE ==")
for __, c in ipairs({
  { "X Y A", "X Y A Z", "the address alone does not make it ours" }, { "A X", "A X Z", "nor in another place" }, { "W A", "W A Z", "nor under another line" },
  { "X A Y", "X Y Z", "in its place it is ours" }, { "A X A", "A X Z", "a copy above it" }, { "X A Y A", "X Y A Z", "a copy below it" }, { "A W A", "A W A Z", "both are kept when it cannot be told" },
}) do
  local db, text = bring(base(), "X\n", "A"); db, text = bring(db, lines(c[1]), "Z"); t(c[3] .. ": X A -> " .. c[1], flat(text), c[2])
end
do -- One of equal blocks is deleted there: the place alone does not say which one.
  local db, old = base(), lines("X A Y A Y"); db.links.hA = { raw_link = "A", sources = src() }; S.record(db, (S.split(old)), { [2] = "hA" })
  local d, text = bring(db, lines("X A Y"), "Z"); t("one of two equal blocks is deleted: X A Y A Y -> X A Y", flat(text), "X A Y Z")
  d, text = bring(db, old, "A"); d, text = bring(d, text, "Z"); t("both are there: ours is known", flat(text), "X Y A Y Z")
  d, text = bring(db, lines("X A Y A Y A"), "Z"); t("a copy is added: ours is known", flat(text), "X Y A Y A Z")
end
do -- Links that differ in the middle only, above it: the whole line counts.
  local x, y = "vless://u@192.0.2.1:443?security=tls&sni=a.test#Name", "vless://u@192.0.2.7:443?security=tls&sni=a.test#Name"
  local db, text = bring(base(), x .. "\n", "A"); db, text = bring(db, y .. "\nA\n", "Z"); t("a similar line above is another line", flat(text), y .. " A Z")
end

print("== DATABASES OF OLDER BUILDS ==")
local function older(managed, text) local db = base(); db.links.hA = { raw_link = "A", sources = src(), managed = managed }; local d, r = bring(db, text, "Z"); return flat(r) end
local x = 31 + ("X"):byte() -- its number for the line "X"
t("without a record: the first line is ours", older(nil, "X\nA\nY\nA\n"), "X Y A Z")
t("the number of 26.12.29, the line is in its place", older(x, "X\nA\nY\n"), "X Y Z"); t("the first line of the file", older(-1, "A\nY\n"), "Y Z")
t("the number of 26.12.29, the line is elsewhere", older(x, "X\nY\nA\n"), "X Y A Z"); t("two such places: both are kept", older(x, "X\nA\nX\nA\n"), "X A X A Z")

print("== DELETED BLOCKS AT RANDOM ==")
do -- The model knows which lines were deleted. What the user has left has to stay, in its order.
  local function within(a, b) local i = 1; for __, l in ipairs(b) do if a[i] == l then i = i + 1 end end; return i > #a end
  -- The same question answered by trying everything: can the text have come about without our line?
  local function without(old, new, n) local seen = {}
    local function go(i, k) if k > #new then return true end; if i > #old then return false end
      local at = i * 100 + k; if seen[at] == nil then seen[at] = (i ~= n and old[i] == new[k] and go(i + 1, k + 1)) or go(i + 1, k) end; return seen[at] end
    return go(1, 1) end
  local lost, wrong, kept, known = nil, nil, 0, 0
  for round = 1, 4000 do
    local names, old, block = { "A", "A", "B", "Y", "X", "" }, {}, {}
    for i = 1, math.random(3) do block[i] = names[math.random(#names)] end
    for i = 1, math.random(5) do if math.random(3) > 1 then for __, l in ipairs(block) do old[#old + 1] = l end else old[#old + 1] = names[math.random(#names)] end end
    local owned, new, mine, at = {}, {}, {}, {}
    for __, l in ipairs({ "A", "B" }) do local all = {}; for n, x in ipairs(old) do if x == l then all[#all + 1] = n end end; if #all > 0 then at[l] = all[math.random(#all)]; owned[at[l]] = name(l) end end
    local gone = {}; for i = 1, math.random(2) do local from = math.random(#old); for n = from, math.min(#old, from + math.random(0, 3)) do gone[n] = true end end
    for n, l in ipairs(old) do
      if math.random(8) == 1 then new[#new + 1] = "new" .. n; mine[#mine + 1] = "new" .. n end -- and something is written there
      if not gone[n] then new[#new + 1] = l; if not owned[n] then mine[#mine + 1] = l end end
    end
    local after, left, has = S.follow(old, owned, new), {}, {}
    for n, l in ipairs(new) do if after[n] then has[l] = true else left[#left + 1] = l end end
    local case = "round " .. round .. ": " .. table.concat(old, ",") .. " -> " .. table.concat(new, ",")
    if not within(mine, left) then lost = lost or case end
    local full, short = {}, {}; for __, l in ipairs(new) do if l ~= "" and not l:find("^new") then short[#short + 1] = l end end
    for l, n in pairs(at) do local m = 0; full = {}; for i, x in ipairs(old) do if x ~= "" then full[#full + 1] = x end; if i == n then m = #full end end
      local count = 0; for __, x in ipairs(full) do if x == l then count = count + 1 end end; for __, x in ipairs(short) do if x == l then count = count - 1 end end
      local sure = count == 0 or not without(full, short, m); if sure then known = known + 1 else kept = kept + 1 end
      if sure ~= (has[l] or false) then wrong = wrong or case .. " (" .. l .. " " .. n .. ")" end
    end
  end
  t("4000 deletions: no line of the user is lost or moved", lost or "", ""); t("ours is ours exactly when nothing else is possible", wrong or "", "")
  t("both happen often enough", kept > 300 and known > 300, true)
end

print("== BUTTONS AND THE EDITOR AT RANDOM, AGAINST THE MODEL ==")
local function put(text) local f = assert(io.open(FILE, "w")); f:write(text); f:close() end
local function get() local f = assert(io.open(FILE)); local s = f:read("*a"); f:close(); return s end
math.randomseed(20261228)
local U = {}; for i = 1, 6 do U[i] = "trojan://p@h" .. i .. ".example:443?sni=s#N" end
local function run(rounds, with_editor)
  local model, db, bad, counts = {}, base(), nil, 0 -- model: { line, ours }
  local function text() local o = {}; for i, m in ipairs(model) do o[i] = m[1] .. "\n" end; return table.concat(o) end
  put("")
  for step = 1, rounds do
    local op = math.random(with_editor and 7 or 6)
    if op == 1 then -- an update: any two of the six links
      local brings = {}; for i = 1, 6 do if math.random(3) == 1 then brings[U[i]] = true end end
      local list = {}; for l in pairs(brings) do list[#list + 1] = l end
      local d, new = bring(db, get(), table.concat(list, " ")); db = d; put(new)
      local left, there = {}, {}
      for __, m in ipairs(model) do if not m[2] or brings[m[1]] then left[#left + 1] = m; there[m[1]] = true end end
      local add = {}; for l in pairs(brings) do if not there[l] then add[#add + 1] = l end end
      table.sort(add, function(a, b) return name(a) < name(b) end)
      for __, l in ipairs(add) do left[#left + 1] = { l, true } end
      model = left
    elseif op == 7 then -- the editor: one line of the user is written, changed or taken away
      local old, i = get(), math.random(#model + 1)
      if model[i] and not model[i][2] and math.random(2) == 1 then table.remove(model, i) else table.insert(model, i, { U[math.random(6)], false }) end
      db = editor(db, old, text()); put(text())
      -- Of equal neighbours the model cannot tell either: take the owners as they are read, if the counts agree.
      local owned, n, m = S.owned(stored(db), (S.split(text()))), {}, {}
      for k, v in ipairs(model) do if v[2] then m[v[1]] = (m[v[1]] or 0) + 1 end; if owned[k] then n[v[1]] = (n[v[1]] or 0) + 1 end end
      for l, c in pairs(n) do if c ~= m[l] then bad = bad or "step " .. step .. ": the editor gave a line of the user away" end end
      for k, v in ipairs(model) do v[2] = owned[k] ~= nil end
    else
      db = stored(db)
      local doc = H.open_links(FILE); H.mark_managed(doc, db)
      local i = #model > 0 and math.random(#model) or nil
      if op == 2 or not i then local l = U[math.random(6)]; H.append_link(doc, H.parse_link_line(l)); model[#model + 1] = { l, false }
      elseif op == 3 and not model[i][2] then H.remove_link(doc, i); table.remove(model, i)
      elseif op == 4 and not model[i][2] then local l = U[math.random(6)]; H.replace_link(doc, i, H.parse_link_line(l)); model[i] = { l, false }
      elseif i < #model then H.swap_links(doc, i, i + 1); model[i], model[i + 1] = model[i + 1], model[i] end
      H.record_managed(doc, db); H.write_links(doc)
    end
    if get() ~= text() then bad = bad or "step " .. step .. ", action " .. op .. ": the file is not the one of the model"; break end
    local owned = S.owned(stored(db), (S.split(get())))
    for k, v in ipairs(model) do if (owned[k] ~= nil) ~= v[2] then bad = bad or "step " .. step .. ", action " .. op .. ": the owner of line " .. k .. " is wrong" end end
    if bad then break end
    if #model > 40 then model, db = {}, base(); put("") end
    counts = counts + 1
  end
  return bad or counts
end
t("3000 random actions with the buttons and updates", run(3000), 3000)
t("3000 more with the text editor", run(3000, true), 3000)
os.remove(FILE)

print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
