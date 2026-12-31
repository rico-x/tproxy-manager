-- How good the servers of the list are and whether to leave the one at work: the "stable"
-- mode of the Watchdog. Pure calculations, no files, no processes and no clock: the time is
-- always passed in, in seconds of the uptime. watchdog_quality_store.lua keeps the history.
--
-- One observation is one check of one link over all check addresses:
--   t    when it was taken        out  "full", "partial" or "failed"
--   ok, total  addresses that answered, addresses asked
--   ms   time of the successful answers, nil when unknown
--   src  "s" the scheduled check of the working proxy, anything else a check of its own
-- Lists of observations go from the oldest to the newest.

local M = {}

M.VERSION = 1
-- Every threshold that is not a setting.
M.C = {
  TTL = 86400,             -- an observation counts for a day
  MIN = 5, MIN_TIMED = 3,  -- observations, and measured times, of a full rating
  NO_BACKGROUND = 900,     -- stands for the interval of the full check when that is off
  RECENT = 5,              -- the window that voluntary changes compare
  SLOW_MS = 350, SLOW_X = 2,         -- slower than this and than the base so many times
  SEVERE_MS = 600, SEVERE_X = 3, SEVERE_GAIN = 2, SEVERE_SCORE = 85,
  LOSS_OF = 10, LOSS_AT = 0.8,       -- answered of the last ten scheduled checks
  TICKS = 3,               -- scheduled checks in a row that say the same
  FASTER = 0.8, FASTER_MS = 50, FASTER_OF = 3,
  FRESH = 120,             -- the newest check of a reserve, with two intervals if longer
  RETURN_OK = 3, RETURN_SCORE = 85, RETURN_WORSE = 5,
  SLOTS = 6, SLOTS_IN = 600, SLOT_GAP = 100, RESERVE_EVERY = 180, RETURN_EVERY = 60,
}
local C = M.C

--------------------------------------------------------------------------
-- Settings
--------------------------------------------------------------------------

M.SETTINGS = {
  { key = "window", default = 30, min = 20, max = 50 },
  { key = "margin", default = 12, min = 5, max = 40 },
  { key = "hold", default = 600, min = 60, max = 3600 },
  { key = "proactive", flag = true },
  { key = "adaptive", flag = true },
  { key = "failback", flag = true },
  { key = "preferred", hash = true },
}

-- The value to keep, or nil when it is not one. Empty means the default.
function M.setting(key, value)
  value = tostring(value == nil and "" or value)
  for _, s in ipairs(M.SETTINGS) do
    if s.key == key then
      if s.flag then return (value == "" or value == "0") and 0 or value == "1" and 1 or nil end
      if s.hash then return (value == "" or (#value == 32 and not value:find("[^0-9a-f]"))) and value or nil end
      if value == "" then return s.default end
      local number = value:match("^%d+$") and #value < 10 and tonumber(value)
      return number and number >= s.min and number <= s.max and number or nil
    end
  end
  return nil
end

-- What each setting is needed for: a damaged one switches that off and nothing else.
local USED_BY = {
  window = { "proactive", "failback" }, margin = { "proactive" }, hold = { "proactive", "failback" },
  preferred = { "failback" },
}

-- raw: the values of UCI by key, with interval and background in seconds. The second result
-- lists the settings that were damaged.
function M.settings(raw)
  local cfg, bad = {}, {}
  for _, s in ipairs(M.SETTINGS) do
    local value = M.setting(s.key, raw[s.key])
    if value == nil then
      bad[#bad + 1] = s.key
      value = s.flag and 0 or s.hash and "" or s.default
    end
    if s.flag then value = value == 1 end
    cfg[s.key] = value
  end
  for _, key in ipairs(bad) do
    for _, used in ipairs(USED_BY[key] or {}) do cfg[used] = false end
  end
  cfg.interval = math.max(1, tonumber(raw.interval) or 60)
  cfg.background = tonumber(raw.background) or 0
  if cfg.background <= 0 then cfg.background = C.NO_BACKGROUND end
  return cfg, bad
end

--------------------------------------------------------------------------
-- Rating
--------------------------------------------------------------------------

function M.median(values)
  local n = #values
  if n == 0 then return nil end
  table.sort(values)
  if n % 2 == 1 then return values[(n + 1) / 2] end
  return (values[n / 2] + values[n / 2 + 1]) / 2
end

-- The last `size` observations of the last day; `want` may leave some out.
function M.window(list, now, size, want)
  local out = {}
  for i = #list, 1, -1 do
    local o = list[i]
    if #out == size or now - o.t > C.TTL then break end
    if o.t <= now and (not want or want(o)) then table.insert(out, 1, o) end
  end
  return out
end

-- n checks, s of them answered; R, C, L, J and score as in docs/testing/watchdog-2.0.md.
function M.rate(list)
  local r = { n = #list, s = 0, timed = 0 }
  if r.n == 0 then return r end
  local coverage, times = 0, {}
  for _, o in ipairs(list) do
    if o.out ~= "failed" then
      r.s = r.s + 1
      coverage = coverage + o.ok / o.total
      if o.ms then times[#times + 1] = o.ms end
    end
  end
  r.timed = #times
  r.R, r.C = r.s / r.n, r.s > 0 and coverage / r.s or 0
  if r.s == 0 then
    if r.n >= C.MIN then r.score = 0 end
    return r
  end
  r.L = M.median(times)
  if not r.L then return r end
  local off = {}
  for i, ms in ipairs(times) do off[i] = math.abs(ms - r.L) end
  r.J = M.median(off)
  if r.timed >= C.MIN_TIMED then
    local score = 100 * r.R * (0.50 + 0.15 * r.C + 0.20 * (50 / (50 + r.J)) + 0.15 * (200 / (200 + r.L)))
    -- The last term keeps an exact half a half: 87.5 may come out as 87.4999999.
    r.score = math.max(0, math.min(100, math.floor(score + 0.5 + 1e-9)))
  end
  return r
end

-- How old the newest check may be.
function M.fresh_for(cfg)
  return math.min(C.TTL, math.max(3 * cfg.interval, 2 * cfg.background))
end

-- The rating of a link: state is "none", "few", "stale" or "ok", and only "ok" is a rating
-- to choose by.
function M.rating(list, now, cfg)
  local seen = M.window(list, now, cfg.window)
  local r = M.rate(seen)
  r.age = r.n > 0 and now - seen[r.n].t or nil
  if r.n == 0 then r.state = "none"
  elseif r.age > M.fresh_for(cfg) then r.state = "stale"
  elseif r.n < C.MIN or not r.score then r.state = "few"
  else r.state = "ok" end
  return r
end

-- Is the first rating better? nil when nothing tells them apart.
function M.better(a, b)
  if a.score ~= b.score then return a.score > b.score end
  if a.R ~= b.R then return a.R > b.R end
  if (a.J or 0) ~= (b.J or 0) then return (a.J or 0) < (b.J or 0) end
  if (a.L or 0) ~= (b.L or 0) then return (a.L or 0) < (b.L or 0) end
  return nil
end

-- Sorts links of one class: those with a rating first, the rest in the order they came in.
function M.order(hashes, ratings)
  local place, out = {}, {}
  for i, hash in ipairs(hashes) do place[hash], out[i] = place[hash] or i, hash end
  table.sort(out, function(a, b)
    local x, y = ratings[a], ratings[b]
    local rated, other = x and x.state == "ok" or false, y and y.state == "ok" or false
    if rated ~= other then return rated end
    if rated then
      local first = M.better(x, y)
      if first ~= nil then return first end
    end
    return place[a] < place[b]
  end)
  return out
end

--------------------------------------------------------------------------
-- What happens to the link at work, check after check
--
-- state: active, since     the link and when it took over, by hand or by itself
--        failed_at         a voluntary change did not work out
--        preferred, away   the preferred link and since when the traffic is elsewhere
--        tick              the last scheduled check
--        slow, base, slow_from   checks in a row above the usual time, that time, their start
--        severe            how many of the last ones were far above it
--        loss, loss_from   checks in a row that found too many failures
--------------------------------------------------------------------------

local function calm(state)
  state.slow, state.base, state.slow_from, state.severe = 0, nil, nil, 0
  state.loss, state.loss_from = 0, nil
end

function M.new_state()
  local state = {}
  calm(state)
  return state
end

-- The link at work. applied: it has just been applied, even if it is the same one.
function M.set_active(state, hash, now, applied)
  if hash == state.active and not applied then return end
  if state.active == state.preferred and hash ~= state.active then state.away = now end
  state.active, state.since = hash, now
  calm(state)
end

function M.set_preferred(state, hash, now)
  if hash == "" then hash = nil end
  if hash ~= state.preferred then state.preferred, state.away = hash, now end
end

-- The scheduled checks of the link since it is at work.
local function own(state)
  return function(o) return o.src == "s" and o.t > state.since end
end

-- A scheduled check. o: the observation, already the last one of list, or nil when it says
-- nothing about the server: no internet, or the link at work is not known.
function M.tick(state, list, o, now, cfg)
  if not o or not state.active then calm(state); state.tick = now; return end
  if state.tick and o.t <= state.tick then return end
  if state.tick and o.t - state.tick > 3 * cfg.interval then calm(state) end
  state.tick = o.t

  local base, from = state.base, state.slow_from
  if state.slow == 0 then
    from = o.t
    local before = {}
    for _, p in ipairs(M.window(list, now, cfg.window, function(p) return p.src == "s" and p.t < o.t end)) do
      if p.out == "full" and p.ms then before[#before + 1] = p.ms end
    end
    base = #before >= C.MIN and M.median(before) or nil
  end
  local slow = o.out == "full" and o.ms and base and o.ms > math.max(C.SLOW_MS, C.SLOW_X * base)
  if slow then
    state.slow, state.base, state.slow_from = state.slow + 1, base, from
    state.severe = o.ms >= math.max(C.SEVERE_MS, C.SEVERE_X * base) and state.severe + 1 or 0
  else
    state.slow, state.base, state.slow_from, state.severe = 0, nil, nil, 0
  end

  local last = M.window(list, now, C.LOSS_OF, own(state))
  local rate = M.rate(last)
  if rate.n == C.LOSS_OF and rate.R <= C.LOSS_AT then
    state.loss = state.loss + 1
    if state.loss == 1 then
      for _, p in ipairs(last) do
        if p.out == "failed" then state.loss_from = p.t; break end
      end
    end
  else
    state.loss, state.loss_from = 0, nil
  end
end

function M.degraded(state) return state.slow >= C.TICKS or state.loss >= C.TICKS end

-- Full answers in a row of the preferred link since the traffic is elsewhere, counted at
-- most once in an interval.
function M.returned(list, state, now, cfg)
  local count, last, newer = 0, nil, now
  for i = #list, 1, -1 do
    local o = list[i]
    if o.t <= (state.away or 0) or o.out ~= "full" or newer - o.t > M.fresh_for(cfg) then break end
    newer = o.t
    if not last or last - o.t >= cfg.interval then count, last = count + 1, o.t end
  end
  return count
end

-- Seconds until the Watchdog may change the link of its own accord.
function M.hold_left(state, now, cfg)
  local from = math.max(state.since or now, state.failed_at or 0)
  return math.max(0, from + cfg.hold - now)
end

--------------------------------------------------------------------------
-- The decision
--------------------------------------------------------------------------

local function last_times(list, count, want)
  local times = {}
  for i = #list, 1, -1 do
    local o = list[i]
    if #times == count then break end
    if o.out == "full" and o.ms and (not want or want(o)) then times[#times + 1] = o.ms end
  end
  return #times == count and M.median(times) or nil
end

-- Is a link that used to work in trouble as well? Its newest check since `from` tells; nil
-- when there was none or when nothing is known about it from before.
local function went_bad(link, from, now)
  local before, last = {}, nil
  if link.last and link.last < from then return nil end
  for _, o in ipairs(link.obs) do
    if now - o.t <= C.TTL and o.t < from and o.out == "full" and o.ms then before[#before + 1] = o.ms end
    if o.t >= from and o.t <= now then last = o end
  end
  if not last or #before < C.MIN_TIMED then return nil end
  return last.out == "failed"
    or (last.out == "full" and last.ms ~= nil and last.ms > math.max(C.SLOW_MS, C.SLOW_X * M.median(before)))
end

-- The link to leave for, or nil. Everything the comparison was based on goes to `out`.
local function backup(s, now, out)
  local state, cfg = s.state, s.cfg
  local mine = s.links[state.active].obs
  local from = math.min(state.loss >= C.TICKS and state.loss_from or now, state.slow >= C.TICKS and state.slow_from or now)
  local recent = M.rate(M.window(mine, now, C.RECENT, own(state)))
  if recent.n < C.RECENT or not recent.score then return nil, "COLD_START" end
  out.score = recent.score
  local my_time = last_times(mine, C.FASTER_OF, own(state))

  local worse, fine = 0, 0
  for hash, link in pairs(s.links) do
    if hash ~= state.active then
      local gone = went_bad(link, from, now)
      if gone then worse = worse + 1 elseif gone == false then fine = fine + 1 end
    end
  end
  if worse >= 2 and worse >= fine then return nil, "COMMON_DEGRADATION" end

  local best, best_rate, best_severe
  local recently = math.max(2 * cfg.interval, C.FRESH)
  for _, hash in ipairs(s.order) do
    local link = s.links[hash]
    if hash ~= state.active and link and not (link.last and now - link.last > recently) and link.usable and link.country_ok then
      local list = M.window(link.obs, now, #link.obs)
      local n = #list
      local full, near = M.rating(link.obs, now, cfg), M.rate(M.window(link.obs, now, C.RECENT))
      if full.state == "ok" and near.n == C.RECENT and near.score and near.C >= recent.C
        and list[n].out == "full" and list[n - 1].out == "full"
        and now - list[n].t <= recently then
        local gap = near.score - recent.score
        if not out.best_score or near.score > out.best_score then out.best, out.best_score = hash, near.score end
        local enough = state.loss >= C.TICKS and gap >= cfg.margin
        local severe = false
        local time = last_times(link.obs, C.FASTER_OF)
        if state.slow >= C.TICKS and my_time and time then
          if gap >= cfg.margin and time <= C.FASTER * my_time and my_time - time >= C.FASTER_MS then enough = true end
          -- The rating hardly sees a time that is long but even, so the margin is waived
          -- when the difference is plain and nothing speaks against the reserve.
          severe = not enough and state.severe >= C.TICKS and time * C.SEVERE_GAIN <= my_time
            and near.s == near.n and near.C == 1 and near.score >= C.SEVERE_SCORE
            and near.score >= recent.score and full.score >= recent.score
        end
        if (enough or severe) and (not best or M.better(near, best_rate)) then
          best, best_rate, best_severe = hash, near, severe
        end
      end
    end
  end
  return best, best and (best_severe and "SEVERE_LATENCY" or "FAILOVER") or "NO_BETTER_BACKUP"
end

-- The rating the preferred link needs for the return, by that of the link at work.
function M.return_needs(mine) return math.max(C.RETURN_SCORE, (mine.score or 0) - C.RETURN_WORSE) end

-- May the traffic go back to the preferred link?
local function preferred_ready(s, now, out)
  local state, cfg = s.state, s.cfg
  local link = state.preferred and s.links[state.preferred]
  if not cfg.failback or not link or state.preferred == state.active then return false end
  out.returned = M.returned(link.obs, state, now, cfg)
  if out.returned < C.RETURN_OK or not link.usable or not link.country_ok then return false end
  local rate, mine = M.rating(link.obs, now, cfg), M.rating(s.links[state.active].obs, now, cfg)
  return rate.state == "ok" and mine.state == "ok" and rate.score >= M.return_needs(mine)
end

-- Does only an old outage stand between the preferred link and the return? By its last
-- checks alone it could go back, so more of them bring the return closer.
local function outage_only(s, now)
  local list = s.links[s.state.preferred].obs
  local needs = M.return_needs(M.rating(s.links[s.state.active].obs, now, s.cfg))
  local rate, near = M.rating(list, now, s.cfg), M.rate(M.window(list, now, C.RECENT))
  return rate.score and rate.score < needs and near.n == C.RECENT and near.score and near.score >= needs
end

-- Whether decide() looks at the other links at all: reading a thousand of them for a check
-- that found nothing would be a waste.
function M.needs_links(state, cfg)
  return (cfg.proactive and M.degraded(state))
    or (cfg.failback and state.preferred ~= nil and state.preferred ~= state.active)
end

-- s: state, cfg, order (hashes in the order of the list), links by hash: obs, usable (the
--    engine runs it, not excluded, not on a pause), country_ok, and to save time perhaps
--    rating and last, the time of the newest observation;
--    blocked: a reason not to act at all; answered: the scheduled check got an answer.
-- Returns action "keep" or "switch" and reason, with target, hold_left, score, best and
-- best_score where they are known.
function M.decide(s, now)
  local state, cfg = s.state, s.cfg
  local out = { action = "keep" }
  if s.blocked then out.reason = s.blocked; return out end
  if not state.active or not s.links[state.active] then out.reason = "UNCERTAIN_ACTIVE"; return out end
  out.hold_left = M.hold_left(state, now, cfg)
  -- Failures below the threshold belong to the counter of failures.
  if not s.answered then out.reason = "FAILED_CHECK"; return out end

  local target, why
  if preferred_ready(s, now, out) then
    target, why = state.preferred, "PREFERRED_RECOVERED"
  elseif cfg.proactive and M.degraded(state) then
    target, why = backup(s, now, out)
  end
  if target then
    out.target = target
    if out.hold_left > 0 then out.reason, out.wanted = "HOLD", why; return out end
    out.action, out.reason = "switch", why
    return out
  end
  local mine = M.rating(s.links[state.active].obs, now, cfg)
  if why then out.reason = why
  elseif state.slow > 0 or state.loss > 0 then out.reason = "DEGRADED"
  elseif mine.state == "none" or mine.state == "few" then out.reason = "COLD_START"
  elseif mine.state == "stale" then out.reason = "STALE"
  else out.reason = "STEADY" end
  return out
end

--------------------------------------------------------------------------
-- Extra checks of the reserve: one link at a time, six in ten minutes
--------------------------------------------------------------------------

-- slots: times and kinds of the last extra checks, { t, kind }, the oldest first; asked:
-- when a link was last tried this way. Returns the hash to check now and its kind.
function M.plan(s, slots, asked, now)
  local state, cfg = s.state, s.cfg
  if not cfg.adaptive or s.blocked or not s.answered or not state.active then return nil end
  local spent, since_other = 0, 0
  for _, slot in ipairs(slots) do
    if now - slot.t < C.SLOTS_IN then spent = spent + 1 end
  end
  if spent >= C.SLOTS then return nil end
  for i = #slots, 1, -1 do
    if slots[i].kind == "other" then break end
    since_other = since_other + 1
  end
  local quiet = #slots == 0 or now - slots[#slots].t >= C.SLOT_GAP

  local function idle(hash)
    local link = s.links[hash]
    local last = link.last or link.obs[#link.obs] and link.obs[#link.obs].t or -math.huge
    return now - math.max(asked[hash] or -math.huge, last)
  end
  local function open(hash)
    local link = s.links[hash]
    return link and hash ~= state.active and link.usable
  end

  local reserve, reserve_rate, other, other_idle
  for _, hash in ipairs(s.order) do
    if open(hash) then
      local rate = s.links[hash].rating or M.rating(s.links[hash].obs, now, cfg)
      if rate.state == "ok" and s.links[hash].country_ok and (not reserve or M.better(rate, reserve_rate)) then
        reserve, reserve_rate = hash, rate
      end
    end
  end
  for _, hash in ipairs(s.order) do
    if open(hash) and hash ~= reserve then
      local waited = idle(hash)
      if waited >= C.RESERVE_EVERY and (not other or waited > other_idle) then other, other_idle = hash, waited end
    end
  end
  -- Every third check goes to a link nobody else would ask about.
  if other and since_other >= 2 then return other, "other" end
  local wanted = cfg.failback and state.preferred
  if not (wanted and open(wanted) and idle(wanted) >= math.max(cfg.interval, C.RETURN_EVERY)) then wanted = nil end
  if wanted and M.returned(s.links[wanted].obs, state, now, cfg) < C.RETURN_OK then return wanted, "preferred" end
  if reserve and cfg.proactive and (state.slow > 0 or state.loss > 0) and idle(reserve) >= cfg.interval then
    return reserve, "reserve"
  end
  if wanted and outage_only(s, now) then return wanted, "preferred" end
  if not quiet then return nil end
  if reserve and idle(reserve) >= C.RESERVE_EVERY then return reserve, "reserve" end
  if other then return other, "other" end
end

return M
