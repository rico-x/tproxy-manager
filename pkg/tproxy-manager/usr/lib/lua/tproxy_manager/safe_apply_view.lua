-- What the user sees of a trial apply: the banner over every tab, its texts, and the
-- answer to the browser. The state itself is in safe_apply.lua.
local M = {}
local trial = require "tproxy_manager.safe_apply"

-- code of safe_apply -> text. %s takes the detail, if there is one.
function M.error_text(code, why, _)
  why = why and why ~= "" and (type(why) == "table" and why or tostring(why)) or nil
  local texts = {
    active = _("A trial of TPROXY settings is not finished yet. Confirm it or roll it back first."),
    others = _("A version change or a backup restore is running. Nothing was changed; try again when it is over."),
    busy = _("Another change of TPROXY settings is running. Nothing was changed; try again."),
    staged = _("There are uncommitted changes of tproxy-manager in UCI. Commit or revert them first: uci changes tproxy-manager"),
    changed = _("The settings were changed elsewhere since this page was opened. Nothing was written: reload the page and repeat your changes."),
    invalid = _("The settings did not pass the check. Nothing was changed."),
    no_base = _("It is not known which settings the running rules were built from, so there would be nothing to go back to. Press Restart once, then try again."),
    base_broken = _("The running rules are incomplete, so there would be nothing to go back to. Press Restart once, then try again."),
    nothing = _("There is nothing to apply: these settings are already working."),
    no_listener = _("The proxy engine is running but does not take all the traffic these rules send to it. Change its configuration first, or this traffic would be lost."),
    engine_lost = _("The proxy engine worked when the trial began and is not running now. Such settings cannot be kept."),
    not_recorded = _("The confirmation could not be written to the flash, so the new settings are not kept yet. Try again before the time is over, otherwise the previous ones come back."),
    space = _("Not enough space, or a file cannot be written. Nothing was changed."),
    write = _("The files could not be written. The previous content is restored."),
    stage = _("Failed to save settings."), read = _("The current settings cannot be read. Nothing was changed."),
    incomplete = _("The files could not be written, and the previous content could not be restored completely."),
    executor = _("The process that applies the settings and can undo them did not start. Nothing was changed."),
    gone = _("This trial is already over."), expired = _("The time to confirm is over: the previous settings are being restored."),
    applying = _("The settings are still being applied. Wait a few seconds."),
    damaged = _("The record of the trial is damaged."),
    unreadable = _("The record of the trial could not be read or checked this time. Nothing was changed; try again."),
    resources_lost = _("Not everything of resource routing works now, so the new settings are not kept yet. If it comes back, confirm again before the time is over; otherwise the previous settings are restored."),
    resources_left = _("Not everything of resource routing is switched off, so the new settings are not kept yet. Confirm again before the time is over; otherwise the previous settings are restored."),
    resources = _("The rules of resource routing cannot work with these settings. Nothing was changed."),
  }
  if type(why) == "table" then why = require("tproxy_manager.resource_build").refused(why) end
  return (texts[code] or _("Failed to save settings.")) .. (why and "\n" .. trial.readable(why, _) or "")
end

local function reason_text(code, _)
  local texts = {
    timeout = _("nobody confirmed them in time"), user = _("at your request"), retry = _("at your request"),
    start = _("the new rules could not be applied"), state = _("the new rules could not be recorded"),
    verify = _("the check of the new rules failed"), no_listener = _("the proxy engine does not take all the traffic of the new rules"),
    engine_lost = _("the proxy engine stopped"),
    timeout_apply = _("applying took too long"), write = _("the files could not be written"), crash = _("applying was interrupted"),
    boot = _("the router was restarted before they were confirmed"), record = _("the trial could not be recorded"),
    resources = _("resource routing did not start, stopped working or could not be switched off"),
    others = _("another operation was running"), damaged = _("the record of the trial is damaged"),
    unreadable = _("the record of the trial could not be read"),
  }
  return texts[code] or code or ""
end

local NAMES = {
  ifaces = "Interfaces", ipv6_enabled = "IPv6", tproxy_port = "Port", tproxy_port_tcp = "TCP port", tproxy_port_udp = "UDP port",
  port_mode = "Port mode", src_mode = "Source mode", log_enabled = "Logging",
}
local function name(option, _) return NAMES[option] and _(NAMES[option]) or option end

-- Names of what is saved but not used by the running rules.
function M.unapplied_text(list, _)
  local names = {}
  for i, k in ipairs(list) do names[i] = name(k, _) end
  return table.concat(names, ", ")
end

local function changes(t, _, pc)
  local rows = {}
  local function value(v) return v and v ~= "" and pc(v) or "—" end
  for __, o in ipairs(t.options) do
    -- The profile of the engine repeats the port of the main settings.
    if not o.name:match("_profile_") then
      rows[#rows + 1] = string.format("<li>%s: <code>%s</code> → <code>%s</code></li>", pc(name(o.name, _)), value(o.before), value(o.after))
    end
  end
  for __, path in ipairs(t.lists) do rows[#rows + 1] = string.format("<li>%s: <code>%s</code></li>", pc(_("List file")), pc(path)) end
  local SIGN = { ["+"] = "+", ["-"] = "−", ["~"] = "≠" }
  for __, line in ipairs(t.copy and require("tproxy_manager.resource_view").trial_lines(t.copy, _) or {}) do
    rows[#rows + 1] = "<li>" .. SIGN[line[1]] .. " " .. pc(line[2]) .. "</li>"
  end
  if t.resources and not t.copy then rows[#rows + 1] = "<li>" .. pc(_("The rules of resource routing are made anew for these settings")) .. "</li>" end
  local shown, earlier = {}, {}
  for __, o in ipairs(t.options) do shown[o.name] = true end
  for __, k in ipairs(t.pending or {}) do if not shown[k] then earlier[#earlier + 1] = k end end
  if #earlier > 0 then
    rows[#rows + 1] = "<li>" .. pc(string.format(_("Saved earlier and not applied yet: %s"), M.unapplied_text(earlier, _))) .. "</li>"
  end
  return #rows > 0 and "<ul style='margin:.3rem 0 .5rem 1.2rem'>" .. table.concat(rows) .. "</ul>" or ""
end

-- The inside of the banner, or "" when there is nothing to say.
function M.inner(s, _, pc)
  local function button(action, label, style)
    return string.format("<button type='submit' class='cbi-button %s' name='_trial' value='%s:%s'>%s</button> ", style, action, pc(s.id or ""), pc(label))
  end
  local function box(level, html, buttons)
    return string.format("<div class='msg %s'>%s%s</div>", level, html, buttons and "<div class='inline-row' style='margin-top:.4rem;white-space:normal'>" .. buttons .. "</div>" or "")
  end
  if s.stage == "prepared" then
    local t, code = trial.prepared()
    if not t then
      if code == "gone" then return "" end
      return box("err", pc(M.error_text(code, nil, _)), button("cancel", _("Do not apply"), "cbi-button-reset"))
    end
    return box("trial", "<strong>" .. pc(_("Ready to apply. Nothing is changed yet.")) .. "</strong>" .. changes(t, _, pc) ..
      pc(string.format(_("The new settings will work for %d seconds. If you do not confirm them, the previous ones come back by themselves, even if this page is closed or the router is not reachable."), trial.WINDOW)),
      button("start", _("Apply for a trial"), "cbi-button-apply") .. button("cancel", _("Do not apply"), "cbi-button-reset"))
  elseif s.stage == "applying" or s.stage == "saving" then
    return box("trial", "<strong>" .. pc(_("Applying the new TPROXY settings…")) .. "</strong><noscript><meta http-equiv='refresh' content='3'></noscript>")
  elseif s.stage == "pending" then
    local note = ""
    if (s.checks or ""):find("engine off", 1, true) then
      note = "\n" .. pc(_("The proxy engine is not running, so passing of the traffic was not checked."))
    end
    return box("trial", "<strong>" .. pc(_("The new TPROXY settings are on trial.")) .. "</strong> " ..
      string.format("%s <strong class='tpm-num' data-left='%d'>%d</strong> %s", pc(_("Time left to confirm:")), s.left, s.left, pc(_("s"))) .. "\n" ..
      pc(_("Check that the internet works on your devices, then keep the settings. Without an answer the previous ones come back.")) .. note,
      button("confirm", _("Keep the new settings"), "cbi-button-apply") .. button("rollback", _("Roll back now"), "cbi-button-reset"))
  elseif s.stage == "rolling_back" then
    return box("trial", "<strong>" .. pc(_("Restoring the previous TPROXY settings…")) .. "</strong><noscript><meta http-equiv='refresh' content='3'></noscript>")
  elseif s.stage == "rollback_incomplete" then
    return box("err", "<strong>" .. pc(_("The previous TPROXY settings could not be restored completely.")) .. "</strong>\n" .. pc(trial.readable(s.errors or "", _)) .. "\n" ..
      pc(_("The saved copies are kept. From a console: /usr/libexec/tproxy-manager/safe-apply rollback")),
      button("rollback", _("Try again"), "cbi-button-apply") ..
      string.format("<button type='submit' class='cbi-button cbi-button-remove' name='_trial' value='discard:%s' data-confirm='%s'>%s</button>",
        pc(s.id or ""), pc(_("Drop the saved copies and keep the files as they are now?")), pc(_("Keep the files as they are"))))
  end
  local last = s.last
  if last and last.outcome == "confirmed" and last.age < 60 then
    return box("info", pc(_("The new TPROXY settings are confirmed and stay.")))
  elseif last and last.outcome == "rolled_back" and last.age < 1800 then
    -- An alarm only for what the user did not ask for.
    local asked = (last.reason == "user" or last.reason == "retry") and last.notes == ""
    return box(asked and "info" or "err", pc(string.format(_("The previous TPROXY settings are restored: %s."), reason_text(last.reason, _))) .. (last.notes ~= "" and "\n" .. pc(trial.readable(last.notes, _)) or ""))
  end
  return ""
end

-- The banner of the page. Works without scripts: its buttons send the form of the page
-- to their own address, which answers with a redirect.
function M.banner(tab, url, token, _, pc)
  local s = trial.status()
  local inner = M.inner(s, _, pc)
  if inner == "" and s.stage == "idle" then return "" end
  inner = inner:gsub("name='_trial'", "formaction='" .. pc(url) .. "' formmethod='post' formnovalidate name='_trial'")
  return string.format([[
<style>.msg.trial{border-color:var(--tpm-warn);background:var(--tpm-neutral-tint)}</style>
<div id="tpm-trial" data-url="%s" data-token="%s" data-stage="%s" data-lost="%s"><button type="submit" name="_noop" value="1" tabindex="-1" aria-hidden="true"
 style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;border:0;overflow:hidden;clip:rect(0,0,0,0)"></button><div data-body role="status" aria-live="polite">%s</div><div class="tpm-svc-hint" data-note></div></div>
<script>
(function(){
  // The first button of the form answers to Enter in a text field: it must not be "keep".
  var box = document.getElementById('tpm-trial'), body = box.querySelector('[data-body]'), note = box.querySelector('[data-note]'),
      stage = box.dataset.stage, started = stage, end = 0, timer = null, busy = false;
  var live = { applying:1, pending:1, rolling_back:1, saving:1 };
  function now(){ return performance.now() / 1000; }
  function left(){ var e = body.querySelector('[data-left]'); if (e) end = now() + Number(e.dataset.left); }
  function tick(){ var e = body.querySelector('[data-left]'); if (e) e.textContent = Math.max(0, Math.ceil(end - now())); }
  function show(r){
    if (r.stage !== stage || r.error) { body.innerHTML = r.html; }
    else { var e = body.querySelector('[data-left]'); if (e) e.dataset.left = r.left; }
    note.textContent = r.error || '';
    var over = live[stage] && !live[r.stage];
    stage = r.stage; left(); tick();
    // Fields of the page show the settings: read them again, unless something was typed.
    if (over && stage === 'idle' && !window.__xray_dirty && box.dataset.fresh !== '1') setTimeout(function(){ location.href = location.pathname + '?tab=%s'; }, 1500);
  }
  function plan(){ clearTimeout(timer); if (live[stage]) timer = setTimeout(function(){ ask(null); }, document.hidden ? 5000 : stage === 'pending' ? 2000 : 700); }
  function ask(action){
    if (busy && !action) return;
    busy = true;
    var x = new XMLHttpRequest();
    x.open(action ? 'POST' : 'GET', box.dataset.url + (action ? '' : '?_=' + Date.now()), true);
    x.timeout = action ? 30000 : 5000;
    if (action) x.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    x.onloadend = function(){
      busy = false;
      var r = null;
      try { if (x.status === 200) r = JSON.parse(x.responseText); } catch (e) {}
      if (r) show(r); else if (live[stage] || action) { note.textContent = box.dataset.lost; if (!live[stage]) body.querySelectorAll('button').forEach(function(b){ b.disabled = false; }); }
      plan();
    };
    x.send(action ? 'ajax=1&_trial=' + encodeURIComponent(action) + '&token=' + encodeURIComponent(box.dataset.token) : null);
  }
  box.addEventListener('click', function(e){
    var b = e.target.closest && e.target.closest('button[name="_trial"]');
    if (!b) return;
    e.preventDefault();
    if (b.dataset.confirm && !confirm(b.dataset.confirm)) return;
    body.querySelectorAll('button').forEach(function(o){ o.disabled = true; });
    ask(b.value);
  });
  left(); setInterval(tick, 500); plan();
  document.addEventListener('visibilitychange', function(){ if (!document.hidden && live[stage]) ask(null); });
})();
</script>]], pc(url), pc(token), pc(s.stage), pc(_("The router does not answer. The time goes on there: without a confirmation it restores the previous settings by itself.")), inner, pc(tab))
end

-- Is there anything to show? Asked on every page, so without loading this file.
-- See trial_shown() in manage.lua.

-- One action of the banner: "confirm:<id>". Returns nil or the text of an error.
function M.act(value, _)
  local action, id = tostring(value or ""):match("^(%l+):(%x*)$")
  local fn = ({ start = trial.start, cancel = trial.cancel, confirm = trial.confirm, rollback = trial.rollback, discard = trial.discard })[action or ""]
  if not fn then return M.error_text("gone", nil, _) end
  local ok, code, why = fn(id)
  if ok then
    -- The executor takes over in a moment: the answer shows its first step, not the old one.
    for __ = 1, action == "start" and 30 or 0 do
      if trial.status().stage ~= "prepared" then break end
      require("nixio").nanosleep(0, 100000000)
    end
    return nil
  end
  return M.error_text(code, why, _)
end

function M.answer(err, _, pc)
  local s = trial.status()
  return { stage = s.stage, left = s.left, html = M.inner(s, _, pc), error = err }
end

return M
