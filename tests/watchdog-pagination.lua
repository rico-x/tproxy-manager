-- The paged link list of the Watchdog: order, filters, pages, equal links, the revision
-- of the file, what a page says about sharing, and that a button changes only the line it
-- stands in: the file is compared byte by byte.
local MODULES = os.getenv("TPM_STAGE_MODULES") or "/usr/lib/lua/luci/model/cbi/tproxy_manager/modules"
local pass, fail = 0, 0
local function t(name, got, want)
  if got == want then pass = pass + 1; print(string.format("  %-66s PASS", name))
  else fail = fail + 1; print(string.format("  %-66s FAIL  <- got %s, want %s", name, tostring(got), tostring(want))) end
end
package.loaded["luci.dispatcher"] = package.loaded["luci.dispatcher"] or { build_url = function(...) return "/" .. table.concat({ ... }, "/") end }
local http = require "luci.http"
local cookie
http.getcookie = function(name) return name == "tpm_wd_view" and cookie or nil end
package.loaded["luci.model.cbi.tproxy_manager.modules.watchdog_helpers"] =
  package.loaded["luci.model.cbi.tproxy_manager.modules.watchdog_helpers"] or assert(loadfile(MODULES .. "/watchdog_helpers.lua"))()
local helpers = package.loaded["luci.model.cbi.tproxy_manager.modules.watchdog_helpers"]
local L = assert(loadfile(MODULES .. "/watchdog_links.lua"))()

local tmp = os.tmpname()
os.remove(tmp); assert(os.execute("mkdir -m 0700 " .. tmp) == 0)
local function put(name, text) local f = assert(io.open(tmp .. "/" .. name, "w")); f:write(text); f:close(); return tmp .. "/" .. name end

-- 130 links of the file; line 60 is a copy of line 5, and all of them have equal names.
local lines = {}
for i = 1, 130 do lines[i] = string.format("trojan://pw%d@h%d.example:443?sni=s#Same name", i, i) end
lines[60] = lines[5]
local file = put("links", table.concat(lines, "\n") .. "\n")
-- Checks: every third works, every fifth fails.
helpers.run_watchdog_command = function() return 0, "RUNNING=no\n" end
helpers.read_countries = function() return {} end
local options = { watchdog_links_file = file, watchdog_subscriptions_file = tmp .. "/none.json", watchdog_share_file = tmp .. "/noshare.json",
  watchdog_template_file = tmp .. "/none.jsonc" }
local function get(k, d) return options[k] or d end
local function collect()
  local d = L.collect(get)
  for i, e in ipairs(d.links) do
    e.state = i % 3 == 0 and { LAST_STATUS = "alive" } or i % 5 == 0 and { LAST_STATUS = "dead" } or {}
    d.countries[e.hash] = ({ "NL", "DE", "FI" })[i % 3 + 1]
  end
  return d
end
local function params(form) return L.params(function(k) return form[k] end) end
local function show(d, form) local p = params(form); return L.view(d, p), p end
local function hashes(v) local o = {}; for i, e in ipairs(v.rows) do o[i] = e.file_index or 0 end; return table.concat(o, " ") end
local function seq(a, b) local o = {}; for i = a, b do o[#o + 1] = i end; return table.concat(o, " ") end

print("== PAGES ==")
local d = collect()
local v, p = show(d, {})
t("50 links on a page by default", #v.rows, 50)
t("the first page is the start of the file", hashes(v), seq(1, 50))
t("equal links are both listed", v.total, 130)
v = show(d, { wl_page = "3" })
t("the last page holds the rest", hashes(v), seq(101, 130))
v = show(d, { wl_page = "99" })
t("a page past the end is the last one", v.page, 3)
v = show(d, { wl_page = "0" })
t("page 0 is the first one", v.page, 1)
v = show(d, { wl_size = "25", wl_page = "2" })
t("25 on a page", hashes(v), seq(26, 50))
v, p = show(d, { wl_size = "100000" })
t("an unknown size is the default", p.size, 50)
v, p = show(d, { wl_sort = "'><script>", wl_state = "x y", wl_page = "1e9" })
t("unknown values are ignored", p.sort .. p.state .. p.page, "1")
cookie = "country.100"
p = params({})
t("the browser's choice is used without fields", p.sort .. p.size, "country100")
p = params({ wl_sort = "", wl_size = "25" })
t("the fields win over the browser's choice", p.sort .. p.size, "25")
cookie = nil

print("== ORDER AND FILTERS OVER THE WHOLE LIST ==")
v = show(d, { wl_sort = "country" })
local works, others, stable = 0, false, true
for __, e in ipairs(v.rows) do
  if e.state.LAST_STATUS == "alive" then works = works + 1; if others then stable = false end else others = true end
end
t("working links of every page come first", works .. tostring(stable), "43true")
local all, last_key, last_index = {}, "", 0
for page = 1, 3 do for __, e in ipairs(show(d, { wl_sort = "country", wl_page = tostring(page) }).rows) do all[#all + 1] = e end end
local ordered, seen = true, {}
for __, e in ipairs(all) do
  local key = (e.state.LAST_STATUS == "alive" and "0" or "1") .. d.countries[e.hash]
  if key < last_key or (key == last_key and e.file_index < last_index) then ordered = false end
  last_key, last_index, seen[e.file_index] = key, e.file_index, true
end
local n = 0; for __ in pairs(seen) do n = n + 1 end
t("sorted pages together hold every link once", #all .. " " .. n, "130 130")
t("links of one country keep the order of the file", ordered, true)
v = show(d, { wl_state = "bad" })
t("the state filter sees every page", v.total, 18)
v = show(d, { wl_q = "H77.example" })
t("the search sees every page", hashes(v), "77")
v = show(d, { wl_q = "no such" })
t("an empty result is one empty page", v.total .. " " .. v.pages .. " " .. v.page, "0 1 1")
v = show(d, { wl_q = "%d+" })
t("the search text is not a pattern", v.total, 0)

print("== A LINK IN ITS PLACE ==")
v = show(d, { wl_focus = d.links[77].hash, wl_page = "1" })
t("the page with the link is opened", v.page .. " " .. v.focus.file_index, "2 77")
v = show(d, { wl_focus = d.links[60].hash })
t("a hash names the first of equal links", v.page .. " " .. v.focus.file_index, "1 5")
v = show(d, { wl_focus = d.links[60].hash .. ":2" })
t("the second one has its own address", v.page .. " " .. v.focus.file_index, "2 60")
v = show(d, { wl_focus = "ffff", wl_page = "2" })
t("an unknown link leaves the page as asked", v.page .. tostring(v.focus), "2nil")
t("equal links are found by their number", helpers.find_place(d.links, d.links[60].hash .. ":2"), 60)
t("the first one has a number too", helpers.find_place(d.links, d.links[60].hash .. ":1"), 5)
t("there is no third one", helpers.find_place(d.links, d.links[60].hash .. ":3"), nil)
t("an address without the number names nothing", helpers.find_place(d.links, d.links[60].hash), nil)

print("== HTML OF A PAGE ==")
local function url(q) return "/x?" .. q end
v, p = show(d, { wl_page = "2" })
local html = L.html(d, p, v, url)
local __, rows = html:gsub("<tr[ >]", "")
t("only the rows of the page are sent", rows, 51)
t("the hash of a link on another page is not sent", html:find(d.links[1].hash, 1, true), nil)
t("the revision of the file is sent", html:find('name="wl_rev" value="' .. L.content_rev(file) .. '"', 1, true) ~= nil, true)
t("the second copy is moved by its number", html:find('name="_wd_move_up" value="' .. d.links[60].hash .. ':2"', 1, true) ~= nil, true)
local __, off = html:gsub('_wd_move_%a+"[^>]*disabled', "")
t("in the order of the file the arrows work", off, 0)
v, p = show(d, {})
__, off = L.html(d, p, v, url):gsub('_wd_move_%a+"[^>]*disabled', "")
t("the first link of the file cannot go up", off, 1)
v, p = show(d, { wl_page = "2", wl_sort = "country" })
__, off = L.html(d, p, v, url):gsub('_wd_move_%a+"[^>]*disabled', "")
t("in another order the arrows are off", off, 100)
v, p = show(d, { wl_q = '"><b>' })
t("the search text is escaped", (L.toolbar(p) .. L.html(d, p, v, url)):find("><b>", 1, true), nil)
t("the way back keeps the place", L.query(params({ wl_page = "2", wl_size = "25", wl_state = "bad", wl_q = "a b&c" })),
  "wl_size=25&wl_page=2&wl_state=bad&wl_q=" .. http.urlencode("a b&c"))

print("== SHARING ==")
d.share_cfg = { selection_mode = "selected", selected = { [d.links[1].hash] = true, [d.links[60].hash] = true } }
v, p = show(d, { wl_page = "2" })
html = L.html(d, p, v, url)
t("the page names the links it speaks for", select(2, html:match('name="share_page_hashes" id="wd%-share%-page" value="([^"]*)"'):gsub("%x+", "")), 50)
t("a marked link of the page is checked", html:match("value='" .. d.links[60].hash .. "'[^>]* checked") ~= nil, true)
d.share_cfg.selection_mode = "all"
html = L.html(d, p, v, url)
t("sharing everything, the page says nothing", html:match('id="wd%-share%-page" value="([^"]*)"'), "")

print("== REVISIONS ==")
local content = L.content_rev(file)
put("links.new", table.concat(lines, "\n") .. "\n")
os.rename(tmp .. "/links.new", file)
t("the same text has the same revision", L.content_rev(file), content)
t("the list and the editor speak of the same one", select(2, helpers.parse_links_file(file)), content)
put("links", "trojan://a@b:1#x\n")
t("another text has another one", L.content_rev(file) ~= content, true)
t("the editor gets the text of the file", L.editor_text(file).text, "trojan://a@b:1#x\n")
t("no file is an empty list for the editor", L.editor_text(tmp .. "/absent").text .. L.editor_text(tmp .. "/absent").rev, "-")
local e, why = L.editor_text(tmp)
t("a file that cannot be read is an error, not an empty list", tostring(e) .. " " .. type(why), "nil string")
put("links", "")
d = collect(); v, p = show(d, {})
t("an empty list is one page without rows", #v.rows .. " " .. v.pages, "0 1")
t("and says so", L.html(d, p, v, url):find("Link list is empty", 1, true) ~= nil, true)

print("== EXCLUDED LINKS ==")
put("links", lines[1] .. "\n")
local H = require "tproxy_manager.proxy_links"
local other = "trojan://x@excluded.example:443#Gone"
options.watchdog_subscriptions_file = put("subs.json", require("luci.jsonc").stringify({ version = 1, next_id = 2,
  subscriptions = { { id = "1", name = "S", url = "https://s.example/" } },
  links = { [H.hash(other)] = { raw_link = other, sources = { ["happ:1"] = { name = "S" } } } },
  excluded = { ["happ:1|" .. H.hash(other)] = 1 }, removed = {} }))
d = L.collect(get)
t("an excluded link follows the links of the file", #d.links .. tostring(d.links[2] and d.links[2].excluded), "2true")
t("and is not offered for sharing", #d.shareable, 1)
v = show(d, { wl_state = "excluded" })
t("it can be shown alone", v.total .. (v.rows[1] and v.rows[1].comment or ""), "1Gone")

--------------------------------------------------------------------------
-- The buttons, through the module itself: a page is opened, the button of the row with a
-- text is pressed with everything the page would send.
--------------------------------------------------------------------------
package.loaded["luci.cbi"] = { SimpleSection = {}, DummyValue = {} }
package.loaded["luci.model.cbi.tproxy_manager.modules.watchdog_links"] = L
local form, went, err, info, commands = {}, nil, nil, nil, {}
http.formvalue = function(name) return form[name] end
http.redirect = function(u) went = u end
http.getenv = function() return nil end
helpers.run_watchdog_command = function(args) commands[#commands + 1] = table.concat(args, " "); return 0, "RUNNING=no\n" end
local W = assert(loadfile(MODULES .. "/watchdog.lua"))()
options.watchdog_subscriptions_file, options.watchdog_links_file = tmp .. "/none.json", tmp .. "/links"
local uci = { get = function(_, _, _, k) return options[k] end, get_all = function() return options end, load = function() end, unload = function() end }
local function send(fields)
  form, went, err, info, commands = fields, nil, nil, nil, {}
  local parts = {}
  local m = {}
  function m:section() return { option = function(_, _, name) parts[name] = parts[name] or {}; return parts[name] end } end
  W.render({ m = m, uci = uci, PKG = "tproxy-manager", service_block = function() end,
    set_err = function(s) err = s end, set_info = function(s) info = s end })
  return not went and parts._watchdog_links and parts._watchdog_links.cfgvalue() or nil
end
local function unescape(s) return (s:gsub("&#(%d+);", function(n) return string.char(tonumber(n)) end):gsub("&quot;", '"'):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&amp;", "&")) end
local function query(s) local r = {}; for k, v in (s or ""):gmatch("([%w_]+)=([^&#]*)") do r[k] = http.urldecode(v) end return r end
-- What the page would send: its hidden and text fields.
local function fields(html, over)
  local r = {}
  for tag in html:gmatch("<input[^>]+>") do
    local name, value = tag:match('name="([^"]+)"'), tag:match('value="([^"]*)"')
    if name and not tag:find("checkbox", 1, true) then r[name] = unescape(value or "") end
  end
  for k, v in pairs(over or {}) do r[k] = v or nil end
  return r
end
local function row(html, text)
  for r in html:gmatch("<tr[^>]*>.-</tr>") do if r:find(text, 1, true) then return r end end
  error("no row with " .. text)
end
local function press(q, text, name, over, between)
  local page = query(q)
  local html = send(page)
  local f = fields(html, over)
  for k, v in pairs(page) do if f[k] == nil then f[k] = v end end
  f[name] = assert(row(html, text):match('name="' .. name .. '" value="([^"]*)"'), "no " .. name)
  if between then between() end
  return send(f)
end
local function save(html, link, over) return send(fields(html, (function() local r = { wd_edit_link = link, _wd_edit_save = "1" }; for k, v in pairs(over or {}) do r[k] = v end; return r end)())) end
local function open_row(q, text, between)
  press(q, text, "_wd_edit_start", nil, between)
  return send(query((went or ""):match("%?(.*)$")))
end
local function editor(html) return html:find('type="text" name="wd_edit_link"', 1, true) ~= nil end
local function edit_row(q, text, link, over)
  local html = open_row(q, text)
  return editor(html) and save(html, link, over) or nil
end
local function bytes() local f = io.open(tmp .. "/links", "rb"); local s = f:read("*a"); f:close(); return s end
local function same(name, want)
  local got = bytes()
  if got == want then return t(name, true, true) end
  local n = 1; while got:byte(n) == want:byte(n) do n = n + 1 end
  t(name, string.format("%q", got:sub(n, n + 60)), string.format("%q", want:sub(n, n + 60)))
end
local TWICE, NEW = "trojan://same@h.example:443?sni=s#Twice", "trojan://new@n.example:443?sni=s#New"
local function link(i) return string.format("trojan://pw%d@h%d.example:443?sni=s#Link%%20%d", i, i, i) end
local HASH, HASH_NEW = H.hash(TWICE), H.hash(NEW)
local head, first, second, middle = "# header\n\n", TWICE .. " # first\n", TWICE .. " # second\n", {}
for i = 1, 24 do middle[i] = link(i) .. (i % 5 == 0 and " # note " .. i or "") .. "\n" end
local text = head .. first .. table.concat(middle) .. second
local Q1, Q2 = "tab=watchdog&wl_size=25", "tab=watchdog&wl_size=25&wl_page=2"

print("== A BUTTON WORKS ON ITS OWN ROW ==")
put("links", text); press(Q2, "second", "_wd_delete")
same("the 26th link, equal to the first, is deleted from page 2", text:sub(1, -#second - 1))
t("and the way back keeps the page", (went or ""):match("wl_page=%d"), "wl_page=2")
put("links", text); press(Q1, "first", "_wd_delete"); same("the first one from page 1", head .. table.concat(middle) .. second)
put("links", text); edit_row(Q2, "second", NEW); same("the second one is edited, its comment stays", text:sub(1, -#second - 1) .. NEW .. " # second\n")
put("links", text); edit_row(Q1, "first", NEW .. " # other"); same("the first one, with a new comment", head .. NEW .. " # other\n" .. table.concat(middle) .. second)
put("links", text); press(Q2, "second", "_wd_move_up"); same("moved over the edge of the page", head .. first .. table.concat(middle, "", 1, 23) .. second .. middle[24])
t("the page follows it", (went or ""):match("wl_focus=(.*)$"), HASH .. ":2")
local one, two, three = TWICE .. " # one\n", TWICE .. " # two\n", TWICE .. " # three\n"
put("links", one .. middle[1] .. two .. three); press("wl_q=two", "two", "_wd_delete"); same("the second of three, found by a search", one .. middle[1] .. three)
put("links", one .. middle[1] .. two .. three); press("wl_sort=country", "three", "_wd_delete"); same("the third one, in another order", one .. middle[1] .. two)
put("links", one .. middle[1] .. two .. three); press(Q1, "three", "_wd_move_up"); same("two equal neighbours change places with their comments", one .. middle[1] .. three .. two)
t("the page follows the moved one", (went or ""):match("wl_focus=(.*)$"), HASH .. ":2")

print("== OTHER BYTES STAY ==")
local raw = "# header\r\n\r\n  " .. TWICE .. " # first  \r\n" .. link(1) .. "\r\n\t" .. link(2) .. "   # tabs\t\n\n" .. TWICE .. "#x\r\n# in between\n" .. TWICE .. " # second"
local function swap(s, a, b) local i, j = s:find(a, 1, true); return s:sub(1, i - 1) .. b .. s:sub(j + 1) end
put("links", raw); press(Q1, "first", "_wd_delete"); same("deleted between CRLF lines", swap(raw, "  " .. TWICE .. " # first  \r\n", ""))
put("links", raw); edit_row(Q1, "first", NEW); same("edited between spaces", swap(raw, TWICE .. " # first", NEW .. " # first"))
put("links", raw); edit_row(Q1, "second", NEW); same("the last line without an end", raw:sub(1, -#(TWICE .. " # second") - 1) .. NEW .. " # second")
put("links", raw); press(Q1, "second", "_wd_move_up")
same("moved up from there: comments between stay where they are", swap(raw:sub(1, -#(TWICE .. " # second") - 1), TWICE .. "#x", TWICE .. " # second") .. TWICE .. "#x")
put("links", raw); send(fields(send(query(Q1)), { wd_add_link = NEW .. " # added", _wd_add = "1" })); same("added after a line without an end", raw .. "\n" .. NEW .. " # added\n")
put("links", link(1)); send(fields(send(query(Q1)), { wd_add_link = NEW, _wd_add = "1" })); same("after the only line", link(1) .. "\n" .. NEW .. "\n")
os.remove(tmp .. "/links"); send(fields(send(query(Q1)), { wd_add_link = NEW, _wd_add = "1" })); same("into a file that was not there", NEW .. "\n")

print("== AN OLD PAGE CHANGES NOTHING ==")
local other = head .. table.concat(middle) .. second
local function changed() put("links", other) end
for __, name in ipairs({ "_wd_delete", "_wd_move_up" }) do
  put("links", text); press(Q2, "second", name, nil, changed); same(name:sub(5) .. " after a change of the file", other); t("it is said", err ~= nil and info == nil, true)
  put("links", text); press(Q2, "second", name, { wl_rev = false }); same(name:sub(5) .. " without the revision", text)
end
put("links", text); local html = open_row(Q2, "second", changed)
t("the editor is not opened", editor(html), false)
put("links", text); html = open_row(Q2, "second"); changed(); html = save(html, NEW)
same("a save after a change of the file", other); t("the typed text is shown apart", html:find('id="wd-kept-link" readonly', 1, true) ~= nil and html:find(NEW, 1, true) ~= nil and not editor(html), true)
put("links", text); html = open_row(Q2, "second"); save(html, NEW, { wd_edit_rev = false }); same("a save without the revision", text)
put("links", text); html = open_row(Q2, "second"); html = save(html, "not a link"); same("a wrong address", text)
t("stays in the field of its row", fields(html).wd_edit_link, "not a link")
save(html, NEW); same("corrected there, it is saved", text:sub(1, -#second - 1) .. NEW .. " # second\n")

print("== A LINK OF A SUBSCRIPTION ==")
local function subscribe() options.watchdog_subscriptions_file = put("subs2.json", require("luci.jsonc").stringify({ version = 1, next_id = 2, subscriptions = {},
  links = { [HASH] = { raw_link = TWICE, sources = { ["url:1"] = { type = "url", id = 1, label = "S" } } } }, excluded = {}, removed = {} })) end
-- Without a comment it can be the line of the subscription, with one it is the user's.
local plain = text:sub(1, -#second - 1) .. TWICE .. "\n"
put("links", plain); press(Q2, "Twice", "_wd_delete", nil, subscribe); same("brought by one meanwhile, it is not deleted", plain)
options.watchdog_subscriptions_file = tmp .. "/none.json"
put("links", plain); html = open_row(Q2, "Twice"); subscribe(); save(html, NEW); same("nor edited", plain)
html = send(query(Q2)); t("its row offers to exclude it, nothing else", row(html, "Twice"):find("_wd_exclude", 1, true) ~= nil and not row(html, "Twice"):find("_wd_edit_start", 1, true) and not row(html, "Twice"):find("_wd_delete", 1, true), true)
html = send(query(Q1)); t("the copy of the user is a local one", row(html, "first"):find("_wd_delete", 1, true) ~= nil and not row(html, "first"):find("_wd_exclude", 1, true), true)
edit_row(Q1, "first", NEW); same("it can be edited", swap(plain, TWICE .. " # first", NEW .. " # first"))
put("links", plain); press(Q1, "first", "_wd_delete"); same("and deleted", head .. table.concat(middle) .. TWICE .. "\n")
options.watchdog_subscriptions_file = put("subs3.json", require("luci.jsonc").stringify({ version = 1, next_id = 2, subscriptions = {}, removed = {}, excluded = { ["url:1|" .. HASH] = 1 },
  links = { [HASH] = { raw_link = TWICE, managed = false, sources = { ["url:1"] = { type = "url", id = 1, label = "S" } } } } }))
put("links", text); html = send(query("tab=watchdog&wl_size=100")); local rows = 0
for r in html:gmatch("<tr[^>]*>.-</tr>") do if r:find("Twice", 1, true) then rows = rows + 1 end end
t("excluded from the subscription: its row can return it, both copies of the user stay local", rows .. tostring(html:find('name="_wd_include" value="' .. HASH, 1, true) ~= nil) .. tostring(row(html, "second"):find("_wd_delete", 1, true) ~= nil), "3truetrue")
options.watchdog_subscriptions_file = tmp .. "/none.json"

print("== A DATABASE OF SUBSCRIPTIONS THAT CANNOT BE READ ==")
do
  local J = require "luci.jsonc"
  local function db(name, s) options.watchdog_subscriptions_file = tmp .. "/" .. name; if s then put(name, s) end end
  local function now() local f = io.open(options.watchdog_subscriptions_file, "rb"); if not f then return nil end local s = f:read("*a"); f:close(); return s end
  local ADD = { _sub_save = "1", sub_name = "New", sub_url = "https://new.example/s", sub_type = "url", sub_timeout = "10", sub_refresh_interval = "3600", sub_enabled = "1" }
  local good = J.stringify({ version = 1, next_id = 2, subscriptions = { { id = 1, name = "Mine", url = "https://mine.example/s", type = "url" } }, links = {}, excluded = {}, removed = {} })
  put("links", text)
  for name, damaged in pairs({ ["cut short"] = good:sub(1, -20), ["an empty file"] = "", ["not an object"] = "[1,2]", ["a wrong type inside"] = '{"version":1,"subscriptions":"x"}' }) do
    db("bad.json", damaged); send(ADD)
    t(name .. ": a subscription is not added", tostring(now() == damaged) .. tostring(err ~= nil) .. tostring(info), "truetruenil")
    db("bad.json", damaged); send({ _sub_delete = "1" }); t(name .. ": nor deleted", tostring(now() == damaged) .. tostring(err ~= nil), "truetrue")
    db("bad.json", damaged); local cli = io.popen("TPROXY_MANAGER_SUBSCRIPTIONS_FILE=" .. options.watchdog_subscriptions_file .. " TPROXY_MANAGER_LINKS_FILE=" .. tmp .. "/links lua " .. (os.getenv("TPM_STAGE_BIN") or "/usr/bin") .. "/tproxy-manager-subscriptions.lua fetch-all 2>&1; echo \" rc=$?\"")
    local said = cli:read("*a"); cli:close()
    t(name .. ": the command line refuses too", tostring(said:find("rc=0", 1, true) == nil) .. tostring(now() == damaged), "truetrue")
  end
  db("bad.json", good:sub(1, -20)); local damaged = now()
  send({ wd_add_link = NEW, _wd_add = "1" }); same("no link is added to the list either", text); t("and it is said", tostring(now() == damaged) .. tostring(err ~= nil), "truetrue")
  send({ _watchdog_save_links_text = "1", watchdog_links_file = tmp .. "/links", watchdog_links_text = NEW .. "\n", watchdog_links_rev = L.content_rev(tmp .. "/links") })
  same("nor is the text of the editor saved", text)
  local page = send(query(Q1)); t("the page shows the links and why", tostring(row(page, "first") ~= nil) .. tostring(L.collect(get).db_problem ~= nil), "truetrue")
  db("dir.json"); os.execute("mkdir " .. options.watchdog_subscriptions_file); send(ADD); t("a path that cannot be read", tostring(err ~= nil) .. tostring(info), "truenil")
  db("first.json"); send(ADD); local first_db = J.parse(now() or "") or {}
  t("the first subscription makes the file", tostring(err) .. #(first_db.subscriptions or {}) .. tostring((first_db.subscriptions or {})[1] and first_db.subscriptions[1].url), "nil1https://new.example/s")
  db("good.json", good); send(ADD); t("the next one is added to those there", tostring(err) .. #(J.parse(now()).subscriptions), "nil2")
  options.watchdog_subscriptions_file = tmp .. "/none.json"
end

print("== WHAT IS KEPT UNDER THE HASH ==")
local function dpi() local r = {}; for __, c in ipairs(commands) do if c:match("^dpi") then r[#r + 1] = c end end return table.concat(r, ";") end
put("links", text); press(Q2, "second", "_wd_delete"); t("an equal link is left: nothing is forgotten", dpi(), "")
press(Q1, "first", "_wd_delete"); t("the last one: it is", dpi(), "dpi-forget-link " .. HASH)
put("links", text); edit_row(Q2, "second", NEW); t("one of two is edited: both have the strategy", dpi(), "dpi-copy " .. HASH .. " " .. HASH_NEW)
edit_row(Q1, "first", NEW); t("the only one: it moves", dpi(), "dpi-move " .. HASH .. " " .. HASH_NEW)
put("links", text); edit_row(Q2, "second", TWICE .. " # again"); t("only the comment: nothing to do", dpi(), "")
local utils = require "luci.model.cbi.tproxy_manager.utils"
local write = utils.secure_write
utils.secure_write = function() return false, "write" end
put("links", first); press(Q1, "first", "_wd_delete"); same("a failed write deletes nothing", first); t("nor the strategy", dpi() .. tostring(err ~= nil), "true")
html = edit_row(Q1, "first", NEW); t("nor is it moved by a failed edit", dpi() .. tostring(err ~= nil), "true"); t("the typed text stays in the row", fields(html or "").wd_edit_link, NEW)
utils.secure_write = write; save(html, NEW); same("and can be saved later", NEW .. " # first\n")
do
  local store = put("dpi", "")
  os.execute("true"); local D = require "tproxy_manager.dpi_strategies"; D.FILE = store
  local A = "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:ttl=3"
  D.main({ "use", HASH, A }); D.main({ "move", HASH, HASH_NEW, "copy" }); local s = D.load().links
  t("a copied strategy is at both links", tostring(s[HASH] == s[HASH_NEW]) .. tostring(s[HASH] ~= nil), "truetrue")
  D.main({ "move", HASH, HASH_NEW }); s = D.load().links; t("a moved one only at the new", tostring(s[HASH]) .. tostring(s[HASH_NEW] ~= nil), "niltrue")
end

os.execute("rm -rf " .. tmp)
print(string.format("\n%d passed, %d failed", pass, fail))
os.exit(fail == 0 and 0 or 1)
