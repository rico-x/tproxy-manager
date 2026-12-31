-- What the Watchdog tab shows of the "stable" mode: the status, the decisions in words,
-- the settings and the window with the checks of one link. The numbers come from
-- watchdog_quality_store.lua, and nothing here is asked of a server. _ translates, pcdata
-- escapes. An unknown code is shown as it is.

local quality = require "tproxy_manager.watchdog_quality"

local M = {}

function M.age_text(seconds, _)
  seconds = math.max(0, tonumber(seconds) or 0)
  if seconds < 60 then return string.format("%d %s", seconds, _("s")) end
  if seconds < 3600 then return string.format("%d %s", math.floor(seconds / 60), _("min")) end
  return string.format("%.1f %s", seconds / 3600, _("h"))
end

function M.state_text(state, _)
  local text = { none = _("No data"), few = _("Few checks"), stale = _("Out of date"), unknown = _("The active link is not known") }
  return text[state] or tostring(state or "")
end

-- The rating or, when there is none to go by, why.
function M.score_text(rating, _)
  if rating.n > 0 and rating.s == 0 then return _("Not available") end
  if rating.state == "ok" then return tostring(rating.score) end
  return M.state_text(rating.state, _)
end

-- One sentence for a decision: a record of the journal or the last one.
function M.reason_text(d, _)
  local kept = _("The current server is kept:") .. " "
  local code = d.reason
  if code == "NO_BETTER_BACKUP" then
    local ahead = d.score and d.best_score and d.best_score - d.score
    if not ahead then return kept .. _("no reserve server has enough fresh checks") end
    if ahead <= 0 then return kept .. _("no reserve server is better") end
    if d.need and ahead >= d.need then return kept .. _("no reserve server is clearly faster") end
    return kept .. string.format(_("the reserve is better by %d points, %d are needed"), ahead, d.need or 0)
  elseif code == "HOLD" then
    return kept .. string.format(_("there is a reason to change, but the pause after the last change is not over, %s left"), M.age_text(d.hold_left, _))
  end
  local text = {
    STEADY = kept .. _("it works as usual"),
    COLD_START = kept .. _("there are not enough checks yet"),
    STALE = kept .. _("its checks are out of date"),
    DEGRADED = kept .. _("it is slower or less reliable than usual at the moment"),
    COMMON_DEGRADATION = kept .. _("the other servers got worse too, so the cause is not this server"),
    FAILED_CHECK = _("The last check failed. The server is changed when the failure threshold is reached."),
    WAN_DOWN = _("The router has no internet access, the check says nothing about the server."),
    TRIAL_ACTIVE = _("The TPROXY settings are on trial, nothing is changed until it ends."),
    SUBSCRIPTIONS_ONLY = _("Subscriptions-only mode: nothing is changed."),
    UNCERTAIN_ACTIVE = _("It is not clear which link of the list has the traffic, so nothing is changed. Apply the link you need."),
    LIST_UNREADABLE = _("The link list could not be read."),
    FAILOVER = _("Changed for a server with a better rating: the previous one had become worse."),
    SEVERE_LATENCY = _("Changed for a faster server: the previous one answered several times slower than usual."),
    PREFERRED_RECOVERED = _("Returned to the preferred server."),
    ROTATED = _("Changed after the failure threshold."),
    REAPPLIED = _("No other link works, the same one was applied again."),
    MANUAL = _("Applied by hand."),
    FORCED = _("Forced rotation."),
    CANDIDATE_FAILED = _("Not changed: the reserve server failed its check."),
    SWITCH_CANCELLED = _("The change was called off: the conditions changed while the reserve was being checked."),
    SWITCH_REVERTED = _("The change did not work out, the previous server is back."),
    SWITCH_NEEDS_RESTART = _("Not changed: the engine would have to be restarted."),
    SWITCH_UNCONFIRMED = _("The change could not be confirmed."),
    SWITCH_INTERRUPTED = _("The change was interrupted, the engine and its configuration were compared again."),
    RECOVERY_FAILED = _("The change did not work out, and the previous server does not answer either. The failure threshold decides now."),
  }
  if (code or ""):match("^STORE_") then return _("The history of checks is not available, nothing is changed.") end
  return text[code] or tostring(code or "")
end

local BAD = { SWITCH_REVERTED = "warn", SWITCH_NEEDS_RESTART = "warn", SWITCH_UNCONFIRMED = "warn", SWITCH_INTERRUPTED = "warn",
  CANDIDATE_FAILED = "warn", RECOVERY_FAILED = "bad", FAILED_CHECK = "warn", UNCERTAIN_ACTIVE = "warn", LIST_UNREADABLE = "bad" }

local SETTING = { window = "Checks in the rating", margin = "Needed advantage, points", hold = "Pause between changes, sec", preferred = "Preferred server" }

--------------------------------------------------------------------------
-- The status under the buttons of the tab
--------------------------------------------------------------------------

-- o: overview() of the store; name(hash) names a link.
function M.status(o, name, _, pcdata)
  local function t(text) return pcdata(text) end
  local out = { "<div class='wd-q-status' id='wd-quality-status'><div class='inline-row' style='gap:.2rem .9rem'>" }
  local function pair(label, value, class)
    out[#out + 1] = string.format("<span><strong>%s:</strong> %s</span>", t(label),
      class and string.format("<span class='%s'>%s</span>", class, t(value)) or t(value))
  end
  local r = o.rating
  -- Without a decision the mode has only been switched on: nothing is known yet, not lost.
  pair(_("Rating of the active server"), not o.active and (o.reason and M.state_text("unknown", _) or _("Waits for the first scheduled check"))
    or r.state == "ok" and string.format(_("%d of 100"), r.score) or M.state_text(r.state, _))
  if o.active and r.n > 0 then
    pair(_("Checks"), string.format("%d (%s %s)", r.n, _("the last one, ago:"), M.age_text(r.age, _)))
  end
  if o.hold_left > 0 then pair(_("Pause between changes, left"), M.age_text(o.hold_left, _)) end
  if o.preferred then
    if not o.preferred_available then pair(_("Preferred server"), _("Not in the list now") .. " (" .. o.preferred:sub(1, 8) .. ")", "warn")
    else
      local text, need = name(o.preferred), quality.C.RETURN_OK
      if o.returned and o.returned < need then text = text .. ", " .. string.format(_("good checks in a row: %d of %d"), o.returned, need)
      elseif o.returned and o.returned_score and o.returned_score < o.return_needs then
        text = text .. ", " .. string.format(_("rating %d, the return needs %d"), o.returned_score, o.return_needs)
      end
      pair(_("Preferred server"), text)
    end
  end
  out[#out + 1] = "</div>"
  if o.changed then
    out[#out + 1] = string.format("<div><strong>%s:</strong> %s <span class='wd-speed'>%s</span></div>", t(_("Last change")),
      t(M.reason_text(o.changed, _)), t(M.age_text(o.changed.age, _) .. " " .. _("ago")))
  end
  if o.reason then
    out[#out + 1] = string.format("<div><strong>%s:</strong> <span class='%s' title='%s'>%s</span>%s</div>", t(_("Last decision")),
      BAD[o.reason] or "", t(o.reason), t(M.reason_text(o.decision, _)),
      o.decision.age and " <span class='wd-speed'>" .. t(M.age_text(o.decision.age, _) .. " " .. _("ago")) .. "</span>" or "")
  end
  if #o.bad > 0 then
    local names = {}
    for i, key in ipairs(o.bad) do names[i] = SETTING[key] and _(SETTING[key]) or key end
    out[#out + 1] = "<div class='bad'>" .. t(_("Damaged settings, what depends on them is off:") .. " " .. table.concat(names, "; ")) .. "</div>"
  end
  if #o.journal > 0 then
    out[#out + 1] = "<details class='wd-details'><summary>" .. t(_("Decisions")) .. ": " .. #o.journal ..
      "</summary><div class='wd-q-journal'><table class='wd-table'><thead><tr><th style='width:5.5rem'>" .. t(_("Ago")) .. "</th><th>" ..
      t(_("Decision")) .. "</th><th style='width:30%'>" .. t(_("Server")) .. "</th><th style='width:7rem'>" .. t(_("Ratings")) .. "</th></tr></thead><tbody>"
    for __, e in ipairs(o.journal) do
      local who = e.active and name(e.active) or "—"
      if e.target and e.target ~= e.active then who = who .. " → " .. name(e.target) end
      out[#out + 1] = string.format("<tr><td class='tpm-num'>%s</td><td class='%s' title='%s'>%s</td><td>%s</td><td class='tpm-num'>%s</td></tr>",
        t(M.age_text(e.age, _)), BAD[e.reason] or "", t(e.reason), t(M.reason_text(e, _)), t(who),
        e.score and e.best_score and string.format("%d → %d", e.score, e.best_score) or e.score and tostring(e.score) or "—")
    end
    out[#out + 1] = "</tbody></table></div></details>"
  end
  out[#out + 1] = string.format([[<div style="margin-top:.4rem"><button class="cbi-button cbi-button-remove" name="_watchdog_quality_clear" value="1" onclick="return confirm('%s')">%s</button></div></div>]],
    t(_("Forget all checks and ratings? The servers and the settings stay as they are.")), t(_("Clear the ratings")))
  return table.concat(out)
end

--------------------------------------------------------------------------
-- The list
--------------------------------------------------------------------------

-- In the row of a link: the rating, which opens the window with its checks.
function M.badge(rating, hash, name, preferred, _, pcdata)
  local class = rating.state ~= "ok" and "" or rating.score >= quality.C.RETURN_SCORE and " ok" or rating.score < 60 and " bad" or ""
  return string.format("<button type='button' class='wd-q-badge%s' data-quality='%s' data-name='%s' title='%s'>%s%s</button>", class, pcdata(hash),
    pcdata(name), pcdata(_("Rating by the last checks. Press to see them.")), preferred and "★ " or "", pcdata(M.score_text(rating, _)))
end

-- For sorting: a rating to go by first, the better one before; nil when equal.
function M.before(a, b)
  local rank = { ok = 1, stale = 2, few = 2 }
  local x, y = rank[a.state] or 3, rank[b.state] or 3
  if x ~= y then return x < y end
  if x == 1 then return quality.better(a, b) end
  return nil
end

--------------------------------------------------------------------------
-- The window with the checks of one link
--------------------------------------------------------------------------

function M.history_html(list, r, _, pcdata)
  local function t(text) return pcdata(text) end
  if #list == 0 then return "<p>" .. t(_("There are no checks of this link in the last 24 hours.")) .. "</p>" end
  local function percent(value) return value and string.format("%d%%", math.floor(value * 100 + 0.5)) or "—" end
  local function ms(value) return value and string.format("%d %s", math.floor(value + 0.5), _("ms")) or "—" end
  local out = { "<div class='wd-grid wd-q-numbers'>" }
  for __, pair in ipairs({
    { _("Rating"), r.score and string.format(_("%d of 100"), r.score) .. (r.state ~= "ok" and " (" .. M.state_text(r.state, _) .. ")" or "") or M.state_text(r.state, _) },
    { _("Answered"), string.format(_("%d of %d checks"), r.s, r.n) .. ", " .. percent(r.R) },
    { _("Check addresses that answered"), r.s > 0 and percent(r.C) or "—" },
    { _("Usual time"), ms(r.L) }, { _("Usual deviation"), ms(r.J) },
  }) do out[#out + 1] = "<span>" .. t(pair[1]) .. "</span><strong>" .. t(pair[2]) .. "</strong>" end
  out[#out + 1] = "</div><div class='wd-q-checks'><table class='wd-table'><thead><tr>"
  for __, title in ipairs({ _("Ago"), _("Result"), _("Addresses"), _("Time"), _("Check") }) do out[#out + 1] = "<th>" .. t(title) .. "</th>" end
  out[#out + 1] = "</tr></thead><tbody>"
  local result = { full = { _("answered"), "ok" }, partial = { _("Partial"), "warn" }, failed = { _("no answer"), "bad" } }
  local source = { s = _("of the active connection"), c = _("of all links"), t = _("by hand"), k = _("before applying"), a = _("extra") }
  for i = #list, 1, -1 do
    local o = list[i]
    out[#out + 1] = string.format("<tr><td class='tpm-num'>%s</td><td class='%s'>%s</td><td class='tpm-num'>%d/%d</td><td class='tpm-num'>%s</td><td>%s</td></tr>",
      t(M.age_text(o.age, _)), result[o.out][2], t(result[o.out][1]), o.ok, o.total, t(ms(o.ms)), t(source[o.src] or o.src))
  end
  out[#out + 1] = "</tbody></table></div>"
  return table.concat(out)
end

-- What the window asks for.
function M.answer(hash, store, _, pcdata)
  if #hash ~= 32 or hash:find("[^0-9a-f]") then return { html = pcdata(_("Wrong link id.")), prefer = "" } end
  local cfg = store.config()
  if not cfg.stable then return { html = pcdata(_("The selection mode is not \"the most stable\", nothing is recorded.")), prefer = "" } end
  local list, r = store.history(hash, cfg)
  local __, listed = store.index(cfg)
  listed = listed and listed[hash]
  return { html = M.history_html(list, r, _, pcdata), prefer = cfg.preferred == hash and "off" or listed and "on" or "" }
end

function M.window(_, pcdata)
  local disp = require "luci.dispatcher"
  local function t(text) return pcdata(text) end
  return table.concat({ [[
<dialog id="wd-quality" aria-labelledby="wd-quality-name" data-url="]], t(disp.build_url("admin", "network", "tproxy_manager_quality")),
    [[" data-loading="]], t(_("Loading…")), [[" data-failed="]], t(_("Failed to load. Close the window and try again.")), [[">
  <h4>]], t(_("Checks of the link")), [[: <span id="wd-quality-name"></span></h4>
  <div id="wd-quality-body" aria-live="polite"></div>
  <div class="wd-buttons" style="margin-top:.6rem">
    <button class="cbi-button cbi-button-apply" name="_wd_prefer" value="">]], t(_("Make it the preferred server")), [[</button>
    <button class="cbi-button cbi-button-remove" name="_wd_unprefer" value="1">]], t(_("Not preferred any more")), [[</button>
    <button type="button" class="cbi-button" data-do="close">]], t(_("Close")), [[</button>
  </div>
</dialog>
<script>
// One window for all links. It asks when it is opened and once: there is no poll.
(function(){
  var box = document.getElementById('wd-quality'), body = document.getElementById('wd-quality-body'), run = null,
      on = box.querySelector('[name=_wd_prefer]'), off = box.querySelector('[name=_wd_unprefer]');
  function close(){ if (run) { run.onloadend = null; run.abort(); run = null; } if (box.close) box.close(); else box.removeAttribute('open'); }
  function open(hash, name){
    document.getElementById('wd-quality-name').textContent = name;
    body.textContent = box.dataset.loading; on.value = hash; on.hidden = off.hidden = true;
    if (box.showModal) box.showModal(); else box.setAttribute('open', '');
    if (run) { run.onloadend = null; run.abort(); }
    var x = run = new XMLHttpRequest();
    x.open('GET', box.dataset.url + '?hash=' + encodeURIComponent(hash) + '&_=' + Date.now(), true);
    x.timeout = 15000;
    x.onloadend = function(){
      var r = null; run = null;
      try { if (x.status === 200) r = JSON.parse(x.responseText); } catch (e) {}
      if (!r) { body.textContent = box.dataset.failed; return; }
      body.innerHTML = r.html; on.hidden = r.prefer !== 'on'; off.hidden = r.prefer !== 'off';
    };
    x.send();
  }
  document.addEventListener('click', function(e){
    var b = e.target.closest && e.target.closest('[data-quality]');
    if (b) { e.preventDefault(); open(b.dataset.quality, b.dataset.name); }
    else if (e.target === box || e.target.closest && e.target.closest('#wd-quality [data-do=close]')) close();
  });
  box.addEventListener('cancel', close);
})();
</script>]] })
end

M.CSS = [[
.wd-q-status{margin-top:.5rem;border-top:1px solid var(--tpm-line);padding-top:.4rem}
.wd-q-status .bad,#wd-quality .bad{color:var(--tpm-bad)}
.wd-q-status .warn,#wd-quality .warn{color:var(--tpm-warn)}
#wd-quality .ok{color:var(--tpm-ok)}
.wd-q-journal,.wd-q-checks{max-height:18rem;overflow:auto;margin-top:.4rem}
.wd-q-badge{font:inherit;font-size:var(--tpm-fs-meta);line-height:1.5;padding:0 .4rem;border:1px solid var(--tpm-line);border-radius:.3rem;background:transparent;color:inherit;cursor:pointer;white-space:nowrap;font-variant-numeric:tabular-nums}
.wd-q-badge.ok{color:var(--tpm-ok)}
.wd-q-badge.bad{color:var(--tpm-bad)}
#wd-quality{margin:auto;box-sizing:border-box;width:min(40rem,calc(100vw - 1.5rem));max-height:calc(100vh - 2rem);overflow:auto;padding:1rem;border:1px solid var(--tpm-line);border-radius:.5rem;background:var(--tpm-surface);color:inherit}
#wd-quality::backdrop{background:rgba(0,0,0,.45)}
#wd-quality h4{margin:0 0 .5rem;overflow-wrap:anywhere}
#wd-quality [hidden]{display:none}
#wd-quality table{table-layout:auto}
.wd-q-numbers{grid-template-columns:auto 1fr;margin-bottom:.5rem}
.wd-stable-settings{border:1px solid var(--tpm-line);border-radius:.45rem;padding:var(--tpm-3);margin:var(--tpm-3) 0}
.wd-stable-settings[hidden]{display:none}
.wd-stable-settings h4{margin:0 0 .4rem}
]]

--------------------------------------------------------------------------
-- Settings
--------------------------------------------------------------------------

-- The block under the selection mode. get(option, default) reads the settings.
function M.settings(get, name, _, pcdata)
  local function t(text) return pcdata(text) end
  local rows = {}
  local function row(label, control, note)
    rows[#rows + 1] = "<label>" .. t(label) .. "</label><span>" .. control .. (note and " <small>" .. t(note) .. "</small>" or "") .. "</span>"
  end
  local function flag(key, label, note)
    row(label, string.format("<input type='checkbox' name='watchdog_quality_%s' value='1'%s>", key, get("watchdog_quality_" .. key, "0") == "1" and " checked" or ""), note)
  end
  local function number(key, label, note)
    for __, s in ipairs(quality.SETTINGS) do
      if s.key == key then
        row(label, string.format("<input type='number' min='%d' max='%d' name='watchdog_quality_%s' value='%s'>", s.min, s.max, key,
          t(get("watchdog_quality_" .. key, tostring(s.default)))), note)
      end
    end
  end
  number("window", _("Checks in the rating"), _("The last checks of a link, not older than a day."))
  flag("proactive", _("Leave a server that got worse"), _("Before it fails altogether: after three checks in a row that are much slower than usual or too many failures, and only for a reserve that is clearly better."))
  number("margin", _("Needed advantage, points"), _("How much better the reserve must be."))
  number("hold", _("Pause between changes, sec"), _("After any change, also one by hand. A server that failed is changed at once."))
  flag("adaptive", _("Check the reserve more often"), _("Extra traffic: up to 6 checks in 10 minutes, one link at a time, each of them asks every check address."))
  local preferred = get("watchdog_quality_preferred", "")
  row(_("Preferred server"), "<strong>" .. t(preferred ~= "" and (name(preferred) or _("Not in the list now") .. " (" .. preferred:sub(1, 8) .. ")") or _("not chosen")) .. "</strong>",
    _("It is chosen in the list: press the rating of a link."))
  flag("failback", _("Return to the preferred server"), _("After three full answers in a row, when it is not worse than the current one. Without checks of all links or extra checks there is nothing to see its recovery by."))
  local mode = get("watchdog_selection_mode", "random")
  return "<div class='wd-stable-settings' id='wd-stable-settings'" .. (mode == "stable" and "" or " hidden") .. "><h4>" .. t(_("The most stable: what it may do")) ..
    "</h4><p class='wd-note'>" .. t(_("After a failure the link with the best rating is tried first. The rating counts answers, their time and how even it is; it is kept in memory until a reboot.")) ..
    "</p><input type='hidden' name='watchdog_quality_form' value='1'><div class='wd-grid'>" .. table.concat(rows) .. "</div></div>" ..
    "<script>document.querySelector('select[name=watchdog_selection_mode]').addEventListener('change',function(){document.getElementById('wd-stable-settings').hidden=this.value!=='stable';});</script>"
end

-- The values of the form for UCI, or nil and what is wrong. value(name) reads a field. A
-- form without the block changes nothing of it.
function M.read_form(value, _)
  if value("watchdog_quality_form") ~= "1" then return {} end
  local out = {}
  for __, s in ipairs(quality.SETTINGS) do
    local name = "watchdog_quality_" .. s.key
    if s.flag then out[name] = value(name) and "1" or "0"
    elseif not s.hash then
      local given = value(name)
      local number = type(given) == "string" and given ~= "" and quality.setting(s.key, given)
      if not number then return nil, string.format(_("%s: a whole number from %d to %d is needed."), _(SETTING[s.key]), s.min, s.max) end
      out[name] = tostring(number)
    end
  end
  return out
end

return M
