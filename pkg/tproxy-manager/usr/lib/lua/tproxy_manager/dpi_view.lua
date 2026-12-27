-- The DPI diagnostics window of the Watchdog tab: what the page and its poll get from
-- the server. Texts are chosen by the codes of watchdog/dpi.sh; an unknown code is
-- shown as it is. _ translates, pcdata escapes, run(args) starts the watchdog script.

local fs = require "nixio.fs"
local jsonc = require "luci.jsonc"

local M = {}

M.JOBS = "/tmp/tproxy-manager-dpi/jobs"
local KEEP_SECONDS = 24 * 3600

local function traits(link)
  local scheme, rest = tostring(link or ""):match("^(%a+)://(.*)$")
  local query = "&" .. ((rest or ""):match("%?([^#]*)") or ""):lower()
  local transport = query:match("&type=(%w*)") or "tcp"
  local security = query:match("&security=(%w*)") or (scheme == "trojan" and "tls" or "none")
  if transport == "" or transport == "raw" then transport = "tcp" end
  local ok = transport == "tcp" and not query:find("&headertype=http", 1, true) and
    (scheme == "vless" and (security == "tls" or security == "reality") or scheme == "trojan" and security == "tls")
  return ok, scheme, transport, security
end

-- Whether the link may be tested, by its text: for the button in its row. What the
-- converter makes of the link decides when the test starts.
function M.fits(link) return (traits(link)) end

function M.support(link, _)
  local ok, scheme, transport, security = traits(link)
  local name = table.concat({ scheme == "trojan" and "Trojan" or (scheme or "?"):upper(), transport:upper(), security:upper() }, ", ")
  return ok, name .. ": " .. (ok and _("supported") or _("not supported, only VLESS with TLS or REALITY and Trojan with TLS over plain TCP"))
end

function M.reason_text(code, _)
  local text = {
    -- the test cannot be started
    disabled = _("DPI diagnostics are switched off in the Watchdog settings."),
    engine_not_xray = _("Only links of Xray can be tested, and another engine is active."),
    nfqws2_missing = _("nfqws2 is not installed. Install zapret2 in /opt/zapret2 first."),
    nfqueue_missing = _("The kernel has no NFQUEUE support. Install kmod-nft-queue."),
    tools_missing = _("A program the test needs is missing: nft, curl, ip, flock, setsid, pgrep or lua."),
    profiles_missing = _("The list of profiles is missing from the package."),
    job_running = _("Another test is running."),
    nfqws2_version = _("This version of zapret2 has not been checked with the profiles, or its Lua libraries were edited."),
    xray_missing = _("Xray is not installed."),
    low_memory = _("Too little free memory for a second Xray."),
    foreign_queue = _("Another packet handler, such as a running zapret2, already takes this connection. It was left alone."),
    mark_conflict = _("Other firewall or routing rules use the packet marks the test needs."),
    queue_busy = _("There is no free NFQUEUE number."),
    route_by_mark = _("The routing rules send marked packets another way, so the comparison would not be fair."),
    engine_changing = _("Xray was being replaced, and that goes first. Start the test again later."),
    -- the link does not fit
    protocol = _("Only VLESS and Trojan are supported."),
    transport = _("Only plain TCP without disguise is supported."),
    security = _("Only TLS and REALITY are supported."),
    chained = _("The outbound works through another outbound."),
    sockopt = _("The outbound template sets socket options the test cannot keep."),
    mark_in_use = _("The outbound template sets a packet mark of its own."),
    ipv6_server = _("The server address is IPv6, the test works over IPv4 only."),
    server_address = _("The server address is not clear."),
    template_ambiguous = _("The outbound template gives several proxy outbounds, or the proxy is not the first one."),
    link = _("Xray does not support this link."),
    -- it failed for a reason of its own
    bad_link_id = _("Wrong link id."),
    bad_profile_id = _("Unknown profile."),
    bad_job_id = _("Wrong test id."),
    job_not_found = _("This test is no longer kept."),
    link_not_found = _("The link is no longer in the list."),
    no_directory = _("The directory for the test could not be made."),
    no_space = _("There is not enough space in /tmp."),
    spawn_failed = _("The test could not be started."),
    render = _("The Xray configuration could not be made from the link."),
    config = _("Xray does not accept the test configuration."),
    port = _("There is no free local port."),
    xray_start = _("The test Xray did not start."),
    nft_failed = _("The temporary firewall rules could not be loaded."),
    server_dns = _("The name of the proxy server does not resolve to an address."),
    server_identity = _("The server showed a wrong certificate or key. The cause is the link or the server, not the way to it."),
    wan_down = _("There is no route to the server."),
    worker_died = _("The test process stopped unexpectedly."),
    runner_killed = _("The test process was stopped from outside."),
    runner_lost = _("The test was interrupted and is not cleaned up yet. Clear the result or start another test, this removes what is left."),
    cleanup_failed = _("The temporary rules or processes could not be removed. New tests are not allowed until they are. Run tproxy-manager-watchdog.sh dpi-stop on the router, or reboot it."),
    -- no conclusion
    baseline_recovered = _("The link started to work without the profile as well."),
    profile_not_confirmed = _("There is no confirmation that the profile handled the connection."),
    different_urls = _("With the profile, each time another check address answered."),
    unstable = _("The link worked with the profile once and failed the second time."),
    check_site_http = _("The check site answered through the link, but with a redirect, a refusal or an error. The link itself passes traffic; try another check address."),
    no_tcp = _("The server does not accept TCP connections. The profile changes only what is sent after that, so there was nothing to compare."),
    attempt_no_tcp = _("In one of the attempts not every request had an open connection to the server, so the attempts cannot be compared."),
    path_unknown = _("It is not known which way the test connection went, so the attempts cannot be compared."),
    incomplete_results = _("curl did not report on every check address, so the attempts cannot be compared."),
    wan_unconfirmed = _("The server does not accept TCP connections, and the router does not reach the internet either."),
    stray_traffic = _("The test connection went over IPv6 or another protocol, those packets were dropped."),
    route_changed = _("The route, the server address or the firewall rules changed during the test."),
    config_changed = _("The link or the settings changed during the test."),
    handler_failed = _("nfqws2 did not start or stopped during the test."),
    xray_died = _("The test Xray stopped during the test."),
    budget = _("The time limit was reached."),
    cancelled = _("The test was cancelled."),
    terminated = _("The test was cancelled."),
  }
  return text[code] or tostring(code or "")
end

function M.phase_text(code, _)
  local text = {
    queued = _("Starting"),
    preflight = _("Checking the link and the router"),
    baseline = _("Attempt without the profile"),
    profile_test = _("Attempt with the profile"),
    control = _("Repeat without the profile"),
    cleanup = _("Removing the temporary rules"),
  }
  return text[code] or tostring(code or "")
end

-- One sentence for the user and the colour it gets.
function M.verdict_text(job, _)
  local why = M.reason_text(job.reason, _)
  if job.verdict == "effect_observed" then
    return _("With the profile the connection worked in 2 checks of 2, without it in 0 of 2. The profile is not applied to the working link."), "ok"
  elseif job.verdict == "no_effect" then
    return _("The link does not work with this profile either, though the profile did handle the connection."), "bad"
  elseif job.verdict == "baseline_ok" then
    if job.reason == "partial" then
      return _("The link works without the profile, but not every check address answers. The profile was not tried."), "warn"
    end
    return _("The link works without the profile. The profile was not tried."), "ok"
  elseif job.verdict == "unsupported" then
    return _("This link cannot be tested.") .. " " .. why, "warn"
  elseif job.verdict == "unavailable" then
    return _("The test is not possible now.") .. " " .. why, "warn"
  elseif job.verdict == "failed" then
    return _("The test failed.") .. " " .. why, "bad"
  elseif job.phase == "cancelled" then
    return why, "warn"
  end
  return _("No conclusion.") .. " " .. why, "warn"
end

local function answer_text(a, _)
  -- Not the same as a request that failed.
  if a.curl_rc == nil then return _("no result") end
  if a.curl_rc == 0 then
    local code = tonumber(a.http) or 0
    local why = code >= 300 and code < 400 and _("redirect") or (code == 401 or code == 403) and _("access denied")
      or code == 429 and _("too many requests") or code >= 500 and _("site error")
    return "HTTP " .. code .. (why and ", " .. why or "")
  end
  local text = {
    [7] = _("no connection"), [28] = _("timed out"), [35] = _("TLS error"), [52] = _("empty answer"),
    [56] = _("connection broken"), [60] = _("wrong certificate"), [97] = _("no connection"),
  }
  return string.format("%s (curl %d)", text[a.curl_rc] or _("error"), tonumber(a.curl_rc) or -1)
end

local function attempts_html(job, _, pcdata)
  if type(job.attempts) ~= "table" or #job.attempts == 0 then return "" end
  local out = { "<div class='wd-dpi-table'><table class='wd-table'><thead><tr>" }
  for __, title in ipairs({ _("Attempt"), _("Profile"), _("Check address"), _("Answer"), _("Time"), _("Handled by the profile") }) do
    out[#out + 1] = "<th>" .. pcdata(title) .. "</th>"
  end
  out[#out + 1] = "</tr></thead><tbody>"
  for __, a in ipairs(job.attempts) do
    local ok = a.curl_rc == 0 and (a.http == 200 or a.http == 204)
    out[#out + 1] = string.format("<tr><td>%d</td><td>%s</td><td>№ %d</td><td class='%s'>%s</td><td class='tpm-num'>%s</td><td>%s</td></tr>",
      tonumber(a.run) or 0, pcdata(a.mode == "B" and _("with") or _("without")), tonumber(a.url) or 0,
      ok and "ok" or "bad", pcdata(answer_text(a, _)),
      pcdata(a.ms == nil and "—" or (tonumber(a.ms) or 0) < 1000 and string.format("%d %s", tonumber(a.ms) or 0, _("ms"))
        or string.format("%.1f %s", a.ms / 1000, _("s"))),
      pcdata(a.mode ~= "B" and "—" or a.profile_hit and _("yes") or _("no")))
  end
  out[#out + 1] = "</tbody></table></div>"
  return table.concat(out)
end

-- saved: the result was there before the window was opened.
function M.job_html(job, _, pcdata, saved)
  local out = {}
  if job.finished then
    if saved then
      out[#out + 1] = "<p class='wd-note'>" .. pcdata(_("Saved result of an earlier test:") .. " "
        .. os.date("%Y-%m-%d %H:%M:%S", tonumber(job.started))) .. "</p>"
    end
    local text, class = M.verdict_text(job, _)
    out[#out + 1] = string.format("<p><strong class='%s'>%s</strong></p>", class, pcdata(text))
    if job.outdated then
      out[#out + 1] = "<p class='warn'>" .. pcdata(_("The settings or the programs have changed since then, so this result no longer applies.")) .. "</p>"
    end
  elseif job.verdict == "failed" then
    out[#out + 1] = "<p><strong class='bad'>" .. pcdata(M.reason_text(job.reason, _)) .. "</strong></p>"
  else
    local steps = { queued = 0, preflight = 1, baseline = 2, profile_test = 3, control = 4, cleanup = 6 }
    local step = steps[job.phase] or 0
    -- The second attempt with the profile comes after the control one.
    if job.phase == "profile_test" and #(job.attempts or {}) > 0 and job.attempts[#job.attempts].run == 3 then step = 5 end
    out[#out + 1] = string.format("<p><progress max='7' value='%d'></progress> <strong>%s</strong></p>", step, pcdata(M.phase_text(job.phase, _)))
  end
  out[#out + 1] = attempts_html(job, _, pcdata)
  local about = {}
  if job.started then about[#about + 1] = os.date("%Y-%m-%d %H:%M:%S", tonumber(job.started)) end
  about[#about + 1] = _("profile") .. " " .. tostring(job.profile_id or "") .. " v" .. tostring(job.profile_version or "")
  if job.engine_version then about[#about + 1] = "Xray " .. tostring(job.engine_version) end
  if job.nfqws2_version then about[#about + 1] = "nfqws2 " .. tostring(job.nfqws2_version) end
  out[#out + 1] = "<p class='wd-note'>" .. pcdata(table.concat(about, ", ")) .. "</p>"
  return table.concat(out)
end

-- The newest test of the link.
local function newest_job(hash)
  local best
  for name in fs.dir(M.JOBS) or function() end do
    local id = name:match("^(%x+)%.json$")
    local job = id and jsonc.parse(fs.readfile(M.JOBS .. "/" .. name) or "")
    if type(job) == "table" and job.link_hash == hash and os.time() - (tonumber(job.started) or 0) < KEEP_SECONDS
      and (not best or tonumber(job.started) > tonumber(best.started)) then best = job end
  end
  return best and best.job_id
end

-- Whether the test is one of this link. An id from the browser counts only then.
local function owns(hash, id)
  if not id:match("^%x+$") or #id ~= 16 then return false end
  local job = jsonc.parse(fs.readfile(M.JOBS .. "/" .. id .. ".json") or "")
  return type(job) == "table" and job.link_hash == hash
end

-- What the window gets. o: hash; action ("start", "cancel", "clear") with profile or
-- job; job alone for the poll of a running test; find_link() for the opening. The poll
-- costs one short command whatever the number of links: only the opening looks at the
-- list of links and at what is installed, and the window keeps that part of the answer.
-- Everything from the browser is checked again by the script.
function M.answer(o, run, _, pcdata)
  local function command(...)
    local __, out = run({ ... })
    local parsed = jsonc.parse(out or "")
    return type(parsed) == "table" and parsed or { verdict = "failed", reason = "spawn_failed" }
  end
  local function shown(id, saved)
    local job = id and command("dpi-status", id, saved and "check" or nil)
    if not job or not job.job_id or job.link_hash ~= o.hash then return { active = false, job = "", html = "" } end
    return {
      active = not job.finished and job.verdict ~= "failed", job = job.job_id,
      html = M.job_html(job, _, pcdata, saved),
    }
  end

  if not o.hash:match("^%x+$") or #o.hash ~= 32 then return { note = M.reason_text("bad_link_id", _) } end
  if o.action == "start" then
    local started = command("dpi-start", o.hash, o.profile)
    if started.verdict then return { note = M.reason_text(started.reason, _) } end
    local reply = shown(started.job_id)
    reply.note = ""
    return reply
  elseif o.action == "clear" then
    -- Only the result on the screen, and only once: a late request finds nothing.
    local reply = { active = false, job = "", html = "", note = "" }
    if owns(o.hash, o.job) then
      local cleared = command("dpi-clear", o.job)
      if cleared.verdict then
        reply = shown(o.job)
        reply.note = M.reason_text(cleared.reason, _)
      end
    end
    return reply
  elseif o.job ~= "" then
    if not owns(o.hash, o.job) then return { active = false, job = "", html = "" } end
    if o.action == "cancel" then command("dpi-cancel", o.job) end
    return shown(o.job)
  end

  local id = newest_job(o.hash)
  local reply = shown(id, true)
  local caps = command("dpi-capabilities")
  local link = o.find_link()
  local supported
  if link then supported, reply.support = M.support(link, _) end
  -- The one job of the router belongs to another link.
  local other = (caps.job_id or "") ~= "" and caps.job_id ~= reply.job
  reply.note = not caps.available and M.reason_text(caps.reason, _) or not link and M.reason_text("link_not_found", _)
    or other and M.reason_text("job_running", _) or ""
  reply.can_start = caps.available == true and supported == true
  reply.profiles = {}
  for __, p in ipairs(caps.profiles or {}) do reply.profiles[#reply.profiles + 1] = p.id end
  return reply
end

-- The window itself, one for all links. Filled in when it is opened: until then the page
-- asks for nothing.
function M.window(_, pcdata)
  local disp = require "luci.dispatcher"
  local function t(text) return pcdata(text) end
  return table.concat({ [[
<style>
#wd-dpi{margin:auto;box-sizing:border-box;width:min(46rem,calc(100vw - 1.5rem));max-height:calc(100vh - 2rem);overflow:auto;padding:1rem;border:1px solid var(--tpm-line);border-radius:.5rem;background:var(--tpm-surface);color:inherit}
#wd-dpi::backdrop{background:rgba(0,0,0,.45)}
#wd-dpi h4{margin:0 0 .3rem;overflow-wrap:anywhere}
#wd-dpi p{margin:.45rem 0}
#wd-dpi progress{vertical-align:middle;width:10rem}
#wd-dpi .wd-dpi-table{overflow-x:auto}
#wd-dpi table{width:100%;min-width:0;table-layout:auto;margin:.5rem 0}
#wd-dpi th,#wd-dpi td{overflow-wrap:normal;word-break:normal;white-space:normal}
@media(max-width:600px){#wd-dpi{padding:.7rem}#wd-dpi th,#wd-dpi td{padding:.2rem .25rem;font-size:.75rem}}
#wd-dpi .ok{color:var(--tpm-ok)}
#wd-dpi .bad{color:var(--tpm-bad)}
#wd-dpi .warn{color:var(--tpm-warn)}
#wd-dpi .wd-dpi-row{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:.6rem 0}
#wd-dpi select{width:auto;min-width:10rem}
</style>
<dialog id="wd-dpi" aria-labelledby="wd-dpi-name">
  <h4>]], t(_("DPI diagnostics")), [[: <span id="wd-dpi-name"></span></h4>
  <p id="wd-dpi-support" class="wd-note"></p>
  <p>]], t(_("The test is temporary. The working connection and the rotation do not change.")), [[</p>
  <div class="wd-dpi-row">
    <label for="wd-dpi-profile">]], t(_("Profile")), [[</label> <select id="wd-dpi-profile"></select>
    <button type="button" class="cbi-button cbi-button-apply" data-do="start">]], t(_("Start")), [[</button>
    <button type="button" class="cbi-button cbi-button-remove" data-do="cancel">]], t(_("Cancel test")), [[</button>
    <button type="button" class="cbi-button cbi-button-reset" data-do="clear">]], t(_("Clear result")), [[</button>
    <button type="button" class="cbi-button" data-do="close">]], t(_("Close")), [[</button>
  </div>
  <p id="wd-dpi-note" class="warn" role="status"></p>
  <div id="wd-dpi-result" aria-live="polite"></div>
</dialog>
<script>
(function(){
  var box = document.getElementById('wd-dpi'), url = ']], disp.build_url("admin", "network", "tproxy_manager_dpi"), [[';
  var token = ']], t(tostring((disp.context or {}).authtoken or "")), [[';
  var hash = '', state = {}, request = null, wanted = '', timer = 0, trouble = '', opened = 0;
  function el(id){ return document.getElementById('wd-dpi-' + id); }
  function button(name){ return box.querySelector('[data-do="' + name + '"]'); }
  function draw(){
    var list = el('profile'), names = state.profiles || [], waiting = !!wanted || (request && request.action);
    if (list.options.length !== names.length) {
      list.textContent = '';
      names.forEach(function(name){ list.add(new Option(name, name)); });
    }
    el('support').textContent = state.support || '';
    el('note').textContent = trouble || state.note || '';
    el('result').innerHTML = state.html || '';
    list.disabled = button('start').disabled = !state.can_start || state.active || waiting;
    button('cancel').disabled = !state.active || waiting;
    button('clear').disabled = state.active || !state.job || waiting;
  }
  // One request at a time. A click during a poll waits for its answer. Without an action:
  // the state of the test on the screen, or everything about the link when there is none.
  function send(action){
    clearTimeout(timer);
    if (request) { if (action) { wanted = action; draw(); } return; }
    var x = request = new XMLHttpRequest(), asked = opened;
    x.action = action;
    if (action) {
      x.open('POST', url, true);
      x.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    } else x.open('GET', url + '?hash=' + hash + (state.active ? '&job=' + state.job : '') + '&_=' + Date.now(), true);
    x.timeout = 30000;
    x.onloadend = function(){
      var next = null, repeat = wanted;
      request = null; wanted = '';
      try { if (x.status === 200) next = JSON.parse(x.responseText); } catch (e) {}
      if (!box.open) return;
      // The window was closed and opened again meanwhile: this answer is not for it.
      if (asked !== opened) { send(''); return; }
      trouble = '';
      if (next) Object.keys(next).forEach(function(key){ state[key] = next[key]; });
      else trouble = x.status === 403 ? ']], t(_("The session has expired. Reload the page.")), [[' : ']], t(_("The router did not answer.")), [[';
      draw();
      if (repeat) send(repeat);
      else if (state.active && x.status !== 403) timer = setTimeout(poll, 2000);
    };
    x.send(action ? 'token=' + encodeURIComponent(token) + '&action=' + action + '&hash=' + hash
      + '&profile=' + encodeURIComponent(el('profile').value) + '&job=' + encodeURIComponent(state.job || '') : null);
    if (action) draw();
  }
  function poll(){
    if (!box.open) return;
    if (document.hidden) { timer = setTimeout(poll, 2000); return; }
    send('');
  }
  document.getElementById('wd-links-pane').addEventListener('click', function(e){
    var b = e.target.closest && e.target.closest('button[data-dpi]');
    if (!b) return;
    hash = b.dataset.dpi; state = {}; wanted = trouble = ''; opened++;
    el('name').textContent = b.dataset.name;
    draw(); box.showModal(); send('');
  });
  box.addEventListener('click', function(e){
    var b = e.target.closest('button[data-do]');
    if (b && b.dataset.do === 'close') box.close();
    else if (b) send(b.dataset.do);
  });
  // Closing the window leaves the test to its time limit; opening it shows the test again.
  box.addEventListener('close', function(){ clearTimeout(timer); });
  // Enter in the window must not send the form of the page.
  box.addEventListener('keydown', function(e){ if (e.key === 'Enter' && e.target.tagName !== 'BUTTON') e.preventDefault(); });
})();
</script>]] })
end

return M
