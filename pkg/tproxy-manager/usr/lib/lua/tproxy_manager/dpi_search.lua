-- Automatic search of the DPI diagnostics: makes nfqws2 strategies out of techniques and
-- their parameters and decides what to try next. Works on text only; dpi_run.sh makes
-- the attempts.
--
-- A strategy is a set of traits: how the first TLS message is cut and where, which fake
-- goes before it, what keeps the server from accepting the fake, how often it is sent.
-- Whatever failed makes similar strategies less interesting, whatever changed the way
-- the connection fails makes them more interesting: the filter reacted to it.

local M = {}

-- pos: places to cut at, the most useful first. fakes: the technique sends fakes itself.
local CUTS = {
  { id = "none" },
  { id = "split", text = "multisplit:pos=%s",
    pos = { "1,midsld", "midsld", "1", "sniext+1", "host+1", "sniext+4", "10,midsld", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1" } },
  { id = "disorder", text = "multidisorder:pos=%s",
    pos = { "1,midsld", "midsld", "1", "sniext+1", "host+1", "sniext+4", "10,midsld", "1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1" } },
  { id = "overlap", text = "multisplit:pos=%s:seqovl=#fake_default_tls:seqovl_pattern=fake_default_tls",
    pos = { "10", "10,midsld", "10,sniext+1", "10,sniext+4" } },
  { id = "overlap1", text = "multisplit:pos=%s:seqovl=1", pos = { "10,midsld", "10", "10,sniext+1" } },
  { id = "disorder_overlap", text = "multidisorder:pos=%s:seqovl_pattern=fake_default_tls",
    pos = { "midsld:seqovl=midsld-1", "sniext+1:seqovl=sniext", "2:seqovl=1", "2,midsld:seqovl=1" } },
  { id = "fakedsplit", fakes = true, text = "fakedsplit:pos=%s", pos = { "midsld", "1", "sniext+1", "host+1" } },
  { id = "fakeddisorder", fakes = true, text = "fakeddisorder:pos=%s", pos = { "midsld", "1", "sniext+1", "host+1" } },
  { id = "hostfake", fakes = true, text = "hostfakesplit%s", pos = { "", ":midhost=midsld", ":disorder_after=", ":nofake1:midhost=midsld", ":host=google.com" } },
}
local FAKES = {
  { id = "none" },
  { id = "tls", text = "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com" },
  { id = "zero", text = "fake:blob=0x00000000" },
  { id = "tls_long", text = "fake:blob=fake_default_tls:tls_mod=rnd,dupsid,padencap" },
}
-- What makes the server drop a fake that the filter believes.
local GUARDS = {
  { id = "md5", text = "tcp_md5" }, { id = "seq", text = "tcp_seq=-3000" }, { id = "ts", text = "tcp_ts=-1000" },
  { id = "badsum", text = "badsum" },
}
for _, ttl in ipairs({ 4, 6, 3, 8, 5, 2, 7, 10 }) do
  GUARDS[#GUARDS + 1] = { id = "ttl", text = "ip_ttl=" .. ttl }
end
local REPEATS = { 1, 6 }

local HIT = ":fwmark=@HIT@"

local function args_of(s)
  local out = {}
  if s.syn then out[#out + 1] = "--lua-desync=syndata" .. HIT end
  out[#out + 1] = "--payload=tls_client_hello"
  local tail = (s.guard and ":" .. s.guard.text or "") .. (s.rep > 1 and ":repeats=" .. s.rep or "") .. HIT
  if s.fake.text then out[#out + 1] = "--lua-desync=" .. s.fake.text .. tail end
  if s.cut.text then
    out[#out + 1] = "--lua-desync=" .. s.cut.text:format(s.pos) .. (s.cut.fakes and tail or HIT)
  end
  return table.concat(out, " ")
end

-- Every strategy that makes sense, with a price: plain ones first.
function M.pool()
  local pool = {}
  local function add(cut, cut_no, pos_no, fake, fake_no, guard, guard_no, rep, syn)
    local s = { cut = cut, pos = cut.pos and cut.pos[pos_no], fake = fake, guard = guard, rep = rep, syn = syn }
    s.price = cut_no * 0.3 + (pos_no - 1) * 0.7 + (fake_no - 1) * 0.6 + (guard_no or 0) * 0.4
      + (rep > 1 and 1 or 0) + (syn and 2 or 0) + (cut_no > 1 and fake_no > 1 and 1 or 0)
    s.args = args_of(s)
    pool[#pool + 1] = s
  end
  for cut_no, cut in ipairs(CUTS) do
    for pos_no = 1, cut.pos and #cut.pos or 1 do
      for fake_no, fake in ipairs(FAKES) do
        local fakes = fake.text or cut.fakes
        -- Together with a fake only the main places: the fake does the work.
        if fakes and (not fake.text or pos_no <= 2 and not cut.fakes) then
          for guard_no, guard in ipairs(GUARDS) do
            for _, rep in ipairs(REPEATS) do add(cut, cut_no, pos_no, fake, fake_no, guard, guard_no, rep) end
          end
        elseif not fakes and cut.text then
          add(cut, cut_no, pos_no, fake, fake_no, nil, nil, 1)
          if pos_no == 1 and (cut.id == "split" or cut.id == "disorder") then
            add(cut, cut_no, pos_no, fake, fake_no, nil, nil, 1, true)
          end
        end
      end
    end
  end
  return pool
end

-- How much two strategies have in common.
local function likeness(a, b)
  local n = 0
  if a.cut == b.cut and a.cut.text then n = n + 2 + (a.pos == b.pos and 1 or 0) end
  if a.fake == b.fake and a.fake.text then n = n + 2 end
  if a.guard and b.guard and a.guard.id == b.guard.id then n = n + (a.guard == b.guard and 2 or 1) end
  if a.syn and b.syn then n = n + 2 end
  return n
end

-- tried: list of { args, result }. Results: "same" - failed the way the link fails
-- without a strategy, "changed" - failed in another way, "once" - worked, but not again,
-- "unclear" - says nothing. Returns the next strategy, or nil when all were tried.
local WEIGHT = { same = -0.5, changed = 1, once = 3, unclear = 0 }

function M.next(tried)
  local pool, by_args, done = M.pool(), {}, {}
  for _, s in ipairs(pool) do by_args[s.args] = s end
  local known = {}
  for _, t in ipairs(tried) do
    done[t.args] = true
    if by_args[t.args] and (WEIGHT[t.result] or 0) ~= 0 then
      known[#known + 1] = { s = by_args[t.args], weight = WEIGHT[t.result] }
    end
  end
  local best, best_score
  for _, s in ipairs(pool) do
    if not done[s.args] then
      local score = -s.price
      for _, k in ipairs(known) do score = score + k.weight * likeness(s, k.s) end
      if not best or score > best_score then best, best_score = s, score end
    end
  end
  return best and best.args
end

-- The same for dpi_run.sh: a file of lines "<result> <args>".
-- What already made another link work is tried before anything from the pool.
function M.choose(path)
  local strategies = require "tproxy_manager.dpi_strategies"
  local tried, done = {}, {}
  for line in io.lines(path) do
    local result, args = line:match("^(%S+) (.+)$")
    if result then tried[#tried + 1] = { result = result, args = args }; done[args] = true end
  end
  for _, item in ipairs(strategies.load().list) do
    local args = strategies.with_hit(item.args)
    if not done[args] then return args end
  end
  return M.next(tried)
end

return M
