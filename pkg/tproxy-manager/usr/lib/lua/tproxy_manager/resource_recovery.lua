-- When a rule "zapret2, the proxy in reserve" uses its reserve and when it comes back.
-- Plain Lua: the process of resource routing brings the observations and does what is
-- decided here. The clock only goes forward, a change of the time of day means nothing.
--
-- Observations about one rule:
--   handler(there)  whether the program that handles the packets is running
--   result(what)    of a check: "ok", "fail" (does not work through the profile and does
--                   through the reserve), "unsure" (anything else says nothing about it and
--                   ends a row of failures or successes)
--   manual(way)     what the user asked for: "reserve", "profile"

local M = {}

M.EVERY = 300                 -- between checks of a profile that works
M.AGAIN = 10                  -- the second failure, at least so much later
M.UNSURE = 60
M.BACKOFF = { 300, 600, 1200, 2400, 3600 }
M.SECOND = 60                 -- the second success
M.STAY = 300                  -- on the reserve at least
M.STABLE = 10                 -- the handler is back
M.RELAPSE, M.PAUSE = 600, 1800
M.WINDOW, M.RELAPSES = 3600, 2

-- o: now, probes (may check by itself), comeback (may return by itself), spread(n): a
-- number from 0 to n that keeps routers and rules from checking at the same moment.
function M.new(o)
  local spread = o.spread or function() return 0 end
  local s = { way = "profile", since = o.now, reason = "", fails = 0, oks = 0, relapses = {} }

  local function plan(at) s.due = o.probes and at or nil end
  local function backoff(now)
    local wait = M.BACKOFF[math.min(s.tries, #M.BACKOFF)]
    plan(now + wait + spread(math.floor(wait / 10)))
  end
  local function reserve(now, reason)
    if s.returned and now - s.returned <= M.RELAPSE then
      local keep = {}
      for _, at in ipairs(s.relapses) do if now - at < M.WINDOW then keep[#keep + 1] = at end end
      keep[#keep + 1] = now
      s.relapses, s.pause = keep, now + M.PAUSE
      if #keep >= M.RELAPSES then s.hold = true end
    end
    s.way, s.since, s.reason, s.fails, s.oks, s.tries, s.returned, s.ready = "reserve", now, reason, 0, 0, 1, nil, nil
    if reason == "failed" then backoff(now) else s.due = nil end
  end
  local function profile(now)
    s.way, s.since, s.returned, s.reason, s.fails, s.oks, s.ready, s.gone = "profile", now, now, "", 0, 0, nil, nil
    plan(now + M.EVERY + spread(30))
  end
  plan(o.now + 30 + spread(M.EVERY))

  -- Each returns "reserve" or "profile" when the way changes now, or nil.
  function s.handler(there, now)
    if not there then
      s.back, s.gone, s.lost = nil, true, now
      if s.way == "profile" then reserve(now, "handler"); return "reserve" end
      -- Why the reserve is used stays. Without the program a check says nothing, and what
      -- was found out before is about a program that is no longer there.
      s.due, s.oks, s.ready = nil, 0, nil
      return nil
    end
    s.back = s.back or now
    if s.way ~= "reserve" or now - s.back < M.STABLE then return nil end
    if s.reason == "failed" and s.gone then backoff(now) end
    s.gone = nil
    -- Nothing was said against the profile: it is as good as before the program stopped.
    if s.reason == "handler" and not s.hold and now >= (s.pause or 0) then profile(now); return "profile" end
  end

  -- from: when the check began, if it is known.
  function s.result(what, now, from)
    s.last, s.last_at = what, now
    -- The program was away since: its own check comes when it is stable again.
    if s.gone or s.lost and from and from <= s.lost then return nil end
    if s.way == "profile" then
      if what == "ok" then s.fails = 0; plan(now + M.EVERY + spread(30))
      elseif what == "fail" then
        if s.fails == 0 or now - s.failed >= M.AGAIN then s.fails, s.failed = s.fails + 1, now end
        if s.fails >= 2 then reserve(now, "failed"); return "reserve" end
        plan(s.failed + M.AGAIN)
      else s.fails = 0; plan(now + M.UNSURE) end
      return nil
    end
    if s.reason ~= "failed" then return nil end
    if what ~= "ok" then
      s.oks, s.ready = 0, nil
      if what == "fail" then s.tries = s.tries + 1 end
      backoff(now)
      return nil
    end
    if s.oks == 0 or now - s.good >= M.SECOND then s.oks, s.good = s.oks + 1, now end
    if s.oks < 2 then plan(now + M.SECOND); return nil end
    if s.hold or not o.comeback then s.ready = true; s.due = nil; return nil end
    local from = math.max(s.since + M.STAY, s.pause or 0)
    if now < from then plan(from); return nil end
    profile(now)
    return "profile"
  end

  function s.manual(way, now)
    s.relapses, s.pause, s.hold = {}, nil, nil
    if way == "reserve" then reserve(now, "manual"); s.relapses, s.pause, s.hold = {}, nil, nil
    else profile(now); s.returned = nil end
    return way
  end
  return s
end

-- What a restart starts with. A success from before is not a fresh one; why the reserve is
-- used and what forbids a return stay. Times are of the clock of the system, which goes on.
function M.saved(s) return { way = s.way, reason = s.reason, hold = s.hold, pause = s.pause, returned = s.returned, relapses = s.relapses } end
function M.restore(s, was, now)
  if not was then return end
  local function past(at) return type(at) == "number" and at <= now and at or nil end
  for _, at in ipairs(type(was.relapses) == "table" and was.relapses or {}) do if past(at) then s.relapses[#s.relapses + 1] = at end end
  local pause = type(was.pause) == "number" and was.pause > now and math.min(was.pause, now + M.PAUSE) or nil
  s.hold, s.pause = was.hold, pause
  if was.way ~= "reserve" then s.returned = past(was.returned); return end
  -- A program that was away is looked at anew, unless a return is forbidden for now.
  if was.reason ~= "failed" and was.reason ~= "manual" and not (was.reason == "handler" and (was.hold or pause)) then return end
  s.way, s.reason, s.since, s.tries = "reserve", was.reason, now, 1
  if s.due then s.due = was.reason == "failed" and now + M.BACKOFF[1] or nil end
end

return M
