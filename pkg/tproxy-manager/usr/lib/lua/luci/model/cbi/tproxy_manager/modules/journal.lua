local cbi = require "luci.cbi"
local SimpleSection, DummyValue = cbi.SimpleSection, cbi.DummyValue
local http = require "luci.http"
local sys = require "luci.sys"
local disp = require "luci.dispatcher"
local jsonc = require "luci.jsonc"
local xml = require "luci.xml"
local utils = require "luci.model.cbi.tproxy_manager.utils"
local journal = require "tproxy_manager.journal"
local _ = require "luci.model.cbi.tproxy_manager.i18n"
local pcdata = xml.pcdata

local CONTROL = "/usr/libexec/tproxy-manager/journal"

local function error_text(code)
  local texts = {
    need_filter = _("Set a source or a destination: logging everything would overload the router."),
    bad_src = _("Source must be an IP address, a CIDR subnet or a MAC address."),
    bad_dst = _("Destination must be an IP address, a CIDR subnet or a domain."),
    bad_port = _("Port must be a number from 1 to 65535."),
    bad_minutes = _("Duration must be from 1 to 240 minutes."),
    family = _("Source and destination belong to different IP versions."),
    resolve = _("The router could not resolve this domain."),
    nft = _("nftables rejected the journal rules. See the system log."),
  }
  return texts[code] or _("The journal could not be started. See the system log.")
end

-- Texts used by the script below. The codes come from tproxy_manager.journal.
local function ui_texts()
  return {
    groups = {
      all = _("All"),
      proxy = _("Through proxy"),
      direct_router = _("Direct: router"),
      direct_engine = _("Direct: proxy engine"),
      blocked_router = _("Blocked: router"),
      blocked_engine = _("Blocked: proxy engine"),
      other = _("No engine decision"),
    },
    reasons = {
      iface = _("interface is not intercepted"),
      l4proto = _("not TCP or UDP"),
      marked = _("already marked"),
      ["local"] = _("addressed to the router itself or broadcast"),
      not_lan = _("source is outside the LAN subnets"),
      src_only = _("source is not in the \"only\" list"),
      src_bypass = _("source is in the bypass list"),
      onlink = _("directly connected network"),
      dst_net = _("destination network is excluded"),
      dst_host = _("destination address is excluded"),
      port = _("port is excluded"),
      port_only = _("port is not in the \"only\" list"),
      inactive = _("interception is off"),
      other = _("did not match the interception rules"),
      no_listener = _("nothing listens on the TPROXY port"),
    },
    to_proxy = _("to proxy engine"),
    direct = _("direct"),
    blocked = _("blocked"),
    by_dns = _("handled by the engine's DNS"),
    unknown = _("unknown outbound"),
    no_router = _("not traced"),
    waiting = _("no record"),
    running = _("Journal is running, time left:"),
    stopped = _("Journal is stopped."),
    ended = _("Journal has stopped."),
    empty = _("No connections match yet. Open the site or the app on the client."),
    nothing = _("No records in this group."),
    lost = _("No response from the router, retrying."),
    packets = _("packets:"),
    clear_failed = _("The journal could not be cleared. See the system log."),
    only = _("Only:"),
    clear = _("Show all resources"),
    period = _("Connections: %d, from %s to %s"),
    hosts = _("hosts:"),
    add_to_list = _("Add to a list"),
    rest = _("Other resources:"),
    kinds = { proxy = _("Through proxy"), direct = _("Direct"), blocked = _("Blocked"), other = _("No decision") },
  }
end

local function render(ctx)
  local m = ctx.m
  local set_err, set_info = ctx.set_err, ctx.set_info

  local function posted(name)
    if http.formvalue(name) ~= "1" or http.getenv("REQUEST_METHOD") ~= "POST" then return false end
    local token = disp.context and disp.context.authtoken
    return token == nil or http.formvalue("token") == token
  end

  if posted("_journal_start") then
    local env = {}
    for __, item in ipairs({ { "TPJ_SRC", "journal_src" }, { "TPJ_DST", "journal_dst" }, { "TPJ_PORT", "journal_port" },
      { "TPJ_MODE", "journal_mode" }, { "TPJ_MINUTES", "journal_minutes" }, { "TPJ_ENGINE", "journal_engine" } }) do
      env[#env + 1] = item[1] .. "=" .. utils.shellescape(utils.trim(http.formvalue(item[2])))
    end
    local out = sys.exec(table.concat(env, " ") .. " " .. CONTROL .. " start 2>/dev/null") or ""
    if out:match("OK%s*$") then
      set_err(nil)
      set_info(nil)
      http.redirect(ctx.self_url({ tab = "journal" }))
    else
      set_info(nil)
      set_err(error_text(out:match("ERROR=(%S+)")))
      -- Keep what was typed: only one of the fields is wrong.
      http.redirect(ctx.self_url({ tab = "journal", src = http.formvalue("journal_src"),
        dst = http.formvalue("journal_dst"), port = http.formvalue("journal_port") }))
    end
    return m
  end
  if posted("_journal_stop") then
    if sys.call(CONTROL .. " stop >/dev/null 2>&1") == 0 then
      set_err(nil)
      set_info(nil)
    else
      set_info(nil)
      set_err(_("The journal could not be stopped. See the system log."))
    end
    ctx.redirect_here("journal")
    return m
  end

  local session = journal.parse_session(ctx.read_file(journal.RUN_DIR .. "/session"))
  local active = session.ACTIVE == "1"

  local sec = m:section(SimpleSection, _("Connection journal"))
  local dv = sec:option(DummyValue, "_journal")
  dv.rawhtml = true
  function dv.cfgvalue()
    -- After a rejected start the address carries what was typed.
    local retry = ctx.fval("src") .. ctx.fval("dst") .. ctx.fval("port") ~= ""
    local function initial(arg, key)
      return pcdata(retry and ctx.fval(arg) or session[key] or "")
    end
    local function choice(name, current, items)
      local out = { "<select name='" .. name .. "' id='" .. name .. "'>" }
      for __, item in ipairs(items) do
        out[#out + 1] = string.format("<option value='%s'%s>%s</option>", item[1],
          item[1] == current and " selected" or "", pcdata(item[2]))
      end
      out[#out + 1] = "</select>"
      return table.concat(out)
    end

    local clients, names = {}, {}
    for __, lease in ipairs(journal.parse_leases(ctx.read_file("/tmp/dhcp.leases"), os.time())) do
      clients[#clients + 1] = string.format(
        "<button type='button' role='option' tabindex='-1' data-ip='%s'><span class='jr-addr'>%s</span> %s</button>",
        pcdata(lease.ip), pcdata(lease.ip), pcdata(lease.name ~= "" and lease.name or lease.mac))
      if lease.name ~= "" then names[lease.ip] = lease.name end
    end
    local pick = #clients > 0 and _("Choose from DHCP leases") or _("No active DHCP leases")

    local minutes = {}
    for __, n in ipairs({ 5, 15, 30, 60, 240 }) do
      minutes[#minutes + 1] = { tostring(n), string.format(_("%d min"), n) }
    end
    -- On by default: without it the engine column is empty with stock configs.
    local detail = not (session.ENGINE_NOTE == "passive")

    local notes = {
      passive = _("The engine log is used as it is configured. If the engine column stays empty, turn on the detailed engine log."),
      stopped = _("The proxy engine was not running, so only router decisions are recorded."),
      unsupported = _("The proxy engine is started by a third-party init script or without a config directory, so its log level was not changed."),
      failed = _("The engine did not accept the detailed log settings. They were reverted and the engine log is used as it is."),
    }
    -- Shown here and not at the end of the page, which may be 500 rows away.
    local err = ctx.get_err()
    local note = active and notes[session.ENGINE_NOTE or ""] or nil

    local config = jsonc.stringify({
      url = disp.build_url("admin", "network", "tproxy_manager_journal"),
      text = ui_texts(),
      names = names,
      token = disp.context and disp.context.authtoken or "",
      -- The first answer comes with the page, a request of its own costs more.
      first = journal.snapshot(ctx.read_file),
    }):gsub("<", "\\u003c") -- host names in it come from the network

    return table.concat({ [[
<style>
/* The CBI row around this markup is a flex container. */
.jr{flex:1 1 100%;min-width:0}
.jr-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(11rem,1fr));gap:var(--tpm-2) var(--tpm-3);max-width:var(--tpm-measure-text)}
.jr-form label{display:block;font-size:var(--tpm-fs-meta);color:var(--tpm-muted);margin-bottom:.15rem;text-align:left;width:auto;float:none;padding:0}
.jr-form input[type=text],.jr-form select{width:100%;max-width:100%;min-width:0;box-sizing:border-box}
.jr-pick{position:relative;display:flex}
.jr-pick input[type=text]{flex:1 1 auto;border-top-right-radius:0;border-bottom-right-radius:0;margin:0}
.jr-pick #jr-lease{flex:0 0 2.4rem;margin:0;padding:0;min-width:0;height:auto;border-top-left-radius:0;border-bottom-left-radius:0}
.jr-pick #jr-lease::before{content:"";display:inline-block;border:.32em solid transparent;border-top-color:currentColor;border-bottom:0;vertical-align:middle}
.jr-menu{position:absolute;z-index:20;top:100%;left:0;min-width:100%;max-width:calc(100vw - 2rem);max-height:18rem;overflow:auto;box-sizing:border-box;margin-top:2px;background:var(--tpm-surface);border:1px solid var(--tpm-line);border-radius:.35rem;box-shadow:0 4px 14px rgba(0,0,0,.25)}
.jr-menu[hidden]{display:none}
.jr-menu button{display:block;width:100%;border:0;background:none;color:inherit;font:inherit;text-align:left;white-space:nowrap;padding:.4rem .6rem;margin:0;cursor:pointer}
.jr-menu button:hover,.jr-menu button:focus{background:var(--tpm-neutral-tint);outline:0}
.jr-menu button[aria-selected=true]{font-weight:600}
.jr-check{display:flex;gap:var(--tpm-2);align-items:flex-start;margin:var(--tpm-3) 0;max-width:var(--tpm-measure-text)}
.jr-check label{width:auto;float:none;text-align:left;padding:0}
.jr-hint{color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.jr-state{display:flex;flex-wrap:wrap;align-items:center;gap:var(--tpm-2) var(--tpm-3);margin:var(--tpm-4) 0 var(--tpm-2)}
.jr-status{font-weight:600}
#jr-clear{margin:0}
#jr-clear[hidden]{display:none}
.jr-groups{display:flex;flex-wrap:wrap;gap:var(--tpm-1);margin:var(--tpm-2) 0}
.jr-groups button{border:1px solid var(--tpm-line);border-radius:.35rem;background:transparent;color:inherit;padding:.25rem .6rem;cursor:pointer;line-height:1.4}
.jr-groups button[aria-pressed=true]{background:var(--tpm-neutral-tint);border-color:currentColor;font-weight:600}
.jr-pane{max-height:min(60vh,36rem);overflow:auto;overscroll-behavior:contain;-webkit-overflow-scrolling:touch;border:1px solid var(--tpm-line);border-radius:.4rem}
.jr-pane:focus-visible{outline:2px solid currentColor;outline-offset:1px}
.jr-pane thead th{position:sticky;top:0;z-index:1;background:var(--tpm-surface)}
.jr-pane .jr-hint{margin:0;padding:var(--tpm-3)}
.jr-table{width:100%;border-collapse:separate;border-spacing:0}
.jr-table th,.jr-table td{border-bottom:1px solid var(--tpm-line);padding:.35rem .5rem;vertical-align:top;text-align:left}
.jr-table td{overflow-wrap:break-word}
.jr-sub,.jr-v6{overflow-wrap:anywhere}
.jr-table .jr-time{white-space:nowrap}
.jr-addr{font-family:var(--tpm-mono);font-size:var(--tpm-fs-code)}
.jr-sub{color:var(--tpm-muted);font-size:var(--tpm-fs-meta)}
.jr-proxy{color:var(--tpm-ok);font-weight:600}
.jr-direct{font-weight:600}
.jr-blocked{color:var(--tpm-bad);font-weight:600}
.jr-only{margin:var(--tpm-2) 0}
.jr h4{margin:var(--tpm-5) 0 var(--tpm-1)}
.jr-link{border:0;background:none;color:inherit;padding:0;margin:0;font:inherit;text-align:left;cursor:pointer;text-decoration:underline;text-underline-offset:.15em;overflow-wrap:anywhere}
.jr-sum .jr-num{text-align:right;white-space:nowrap}
.jr-sum td:first-child{width:32%;min-width:11rem}
.jr-sum .jr-share{width:22%}
.jr-bar{display:flex;gap:2px;height:.7rem;min-width:3px}
.jr-bar i{display:block;min-width:3px;border-radius:2px;box-sizing:border-box}
.jr-key{display:inline-block;width:.7em;height:.7em;border-radius:2px;box-sizing:border-box;margin-right:.35em}
.jr-k-proxy{background:var(--tpm-ok)}
.jr-k-direct{background:#8a8f98}
.jr-k-blocked{background:var(--tpm-bad)}
.jr-k-other{border:1px solid #8a8f98}
@media (max-width:760px){
  .jr-pane{padding:var(--tpm-1)}
  .jr-sum .jr-num{text-align:left}
  .jr-sum td[data-th]::before{margin-right:.6em;min-width:10em}
}
</style>
<div class="jr">
<p class="jr-hint">]], pcdata(_("Shows how each connection is decided on both levels: by the router's rules and then by the proxy engine.")), [[</p>
<div class="jr-form">
  <div><label for="journal_src">]], pcdata(_("Source (IP, subnet or MAC)")), [[</label>
    <div class="jr-pick"><input type="text" id="journal_src" name="journal_src" autocomplete="off" placeholder="192.168.1.50" value="]], initial("src", "SRC"), [[">
    <button type="button" class="cbi-button" id="jr-lease" aria-haspopup="listbox" aria-expanded="false" aria-controls="jr-menu" title="]],
      pcdata(pick), [[" aria-label="]], pcdata(pick), [["]], #clients == 0 and " disabled" or "", [[></button>
    <div class="jr-menu" id="jr-menu" role="listbox" aria-label="]], pcdata(pick), [[" hidden>]], table.concat(clients), [[</div></div></div>
  <div><label for="journal_dst">]], pcdata(_("Destination (IP, subnet or domain)")), [[</label>
    <input type="text" id="journal_dst" name="journal_dst" autocomplete="off" placeholder="example.com" value="]], initial("dst", "DST"), [["></div>
  <div><label for="journal_port">]], pcdata(_("Destination port")), [[</label>
    <input type="text" id="journal_port" name="journal_port" inputmode="numeric" autocomplete="off" placeholder="443" value="]], initial("port", "PORT"), [["></div>
  <div><label for="journal_mode">]], pcdata(_("Record")), [[</label>]],
      choice("journal_mode", session.MODE or "new", { { "new", _("New connections") }, { "all", _("Every packet") } }), [[</div>
  <div><label for="journal_minutes">]], pcdata(_("Stop after")), [[</label>]],
      choice("journal_minutes", session.MINUTES or "15", minutes), [[</div>
</div>
<div class="jr-check"><input type="checkbox" id="journal_engine" name="journal_engine" value="1"]], detail and " checked" or "", [[>
  <label for="journal_engine">]], pcdata(_("Detailed proxy engine log")), [[<br><span class="jr-hint">]],
      pcdata(_("Needed to see what the engine sends directly or blocks. The engine restarts when the journal starts and stops, open connections drop.")), [[</span></label></div>
<div>
  <button class="cbi-button cbi-button-apply" name="_journal_start" value="1">]], pcdata(active and _("Restart with this filter") or _("Start journal")), [[</button>
  ]], active and ("<button class='cbi-button cbi-button-remove' name='_journal_stop' value='1'>" .. pcdata(_("Stop journal")) .. "</button>") or "", [[
</div>
<div class="jr-state"><div class="jr-status" id="jr-status" role="status"></div>
  <button type="button" class="cbi-button" id="jr-clear" hidden>]], pcdata(_("Clear journal")), [[</button></div>
]], err ~= "" and ("<div class='msg err'>" .. pcdata(err) .. "</div>") or "", note and ("<p class='jr-hint'>" .. pcdata(note) .. "</p>") or "", [[
<div class="jr-groups" id="jr-groups"></div>
<div class="jr-only" id="jr-only" hidden></div>
<div class="jr-pane" id="jr-pane" tabindex="0" role="region" aria-label="]], pcdata(_("Connection journal")), [["><table class="jr-table tpm-cards" id="jr-log"><thead><tr>
<th>]], pcdata(_("Time")), "</th><th>", pcdata(_("Source")), "</th><th>", pcdata(_("Destination")), "</th><th>",
      pcdata(_("Router")), "</th><th>", pcdata(_("Proxy engine")), [[</th></tr></thead>
<tbody id="jr-rows"></tbody></table>
<p class="jr-hint" id="jr-empty" hidden></p></div>
<div id="jr-summary" hidden>
<h4>]], pcdata(_("Traffic by resource")), [[</h4>
<p class="jr-hint"><span id="jr-period"></span> ]], pcdata(_("Choose a resource to see only its connections in the journal.")), [[</p>
<div class="jr-groups" id="jr-by">
  <button type="button" data-by="domain" aria-pressed="true">]], pcdata(_("By domain")), [[</button>
  <button type="button" data-by="name" aria-pressed="false">]], pcdata(_("By host")), [[</button>
</div>
<div class="jr-pane" tabindex="0" role="region" aria-label="]], pcdata(_("Traffic by resource")), [["><table class="jr-table jr-sum tpm-cards"><thead><tr>
<th>]], pcdata(_("Resource")), '</th><th class="jr-num">', pcdata(_("Connections")), '</th><th class="jr-share"></th>', [[
<th class="jr-num"><span class="jr-key jr-k-proxy"></span>]], pcdata(_("Through proxy")), [[</th>
<th class="jr-num"><span class="jr-key jr-k-direct"></span>]], pcdata(_("Direct")), [[</th>
<th class="jr-num"><span class="jr-key jr-k-blocked"></span>]], pcdata(_("Blocked")), [[</th>
<th class="jr-num"><span class="jr-key jr-k-other"></span>]], pcdata(_("No decision")), [[</th></tr></thead>
<tbody id="jr-sum-rows"></tbody></table></div>
</div>
</div>
<script>
(function(){
  var cfg = ]], config, [[;
  var T = cfg.text, group = 'all', only = null, by = 'domain', data = null, wasActive = ]], active and "true" or "false", [[;
  var order = ['all','proxy','direct_router','direct_engine','blocked_router','blocked_engine','other'];
  var $ = function(id){ return document.getElementById(id); };
  var heads = [].map.call(document.querySelectorAll('#jr-log th'), function(th){ return th.textContent; });

  // Host names and log text come from the network: only ever set as text.
  function el(tag, cls, text){
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function addr(ip, port){ return port ? (ip.indexOf(':') >= 0 ? '[' + ip + ']' : ip) + ':' + port : ip; }
  function addrClass(ip){ return ip.indexOf(':') >= 0 ? 'jr-addr jr-v6' : 'jr-addr'; }
  function clock(ts){ return new Date(ts * 1000).toLocaleTimeString([], { hour12: false }); }
  function sub(cell, text){ if (text) cell.appendChild(el('div', 'jr-sub', text)); }

  function routerCell(r){
    var c = el('td');
    if (!r.route) { c.appendChild(el('span', 'jr-sub', T.no_router)); return c; }
    c.appendChild(el('span', r.blocked ? 'jr-blocked' : r.route === 'proxy' ? 'jr-proxy' : 'jr-direct',
      r.blocked ? T.blocked : r.route === 'proxy' ? T.to_proxy : T.direct + (r.oif ? ' (' + r.oif + ')' : '')));
    sub(c, T.reasons[r.reason]);
    sub(c, r.block_rule);
    if (r.rule) c.title = r.rule;
    return c;
  }
  function engineCell(r){
    var c = el('td');
    if (!r.decision) {
      if (r.route === 'proxy' && !r.blocked) c.appendChild(el('span', 'jr-sub', T.waiting));
      return c;
    }
    var known = { proxy: ['jr-proxy', T.groups.proxy], direct: ['jr-direct', T.direct], block: ['jr-blocked', T.blocked], dns: ['', T.by_dns] }[r.decision] || ['', T.unknown];
    c.appendChild(el('span', known[0], known[1]));
    sub(c, r.outbound);
    sub(c, r.engine_rule);
    if (r.error) c.appendChild(el('div', 'jr-sub jr-blocked', r.error));
    return c;
  }
  // The lease list only fills the source field, which is what is submitted.
  var src = $('journal_src'), pick = $('jr-lease'), menu = $('jr-menu');
  var leases = [].slice.call(menu.children);
  function toggleMenu(open, refocus){
    menu.hidden = !open;
    pick.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (!open) { if (refocus) pick.focus(); return; }
    var current = leases[0];
    leases.forEach(function(b){
      var same = b.getAttribute('data-ip') === src.value.trim();
      b.setAttribute('aria-selected', same ? 'true' : 'false');
      if (same) current = b;
    });
    current.focus();
  }
  pick.onclick = function(){ toggleMenu(menu.hidden); };
  leases.forEach(function(b){
    b.onclick = function(){ src.value = b.getAttribute('data-ip'); toggleMenu(false, true); };
  });
  menu.onkeydown = function(e){
    var at = leases.indexOf(document.activeElement), to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: leases.length - 1 }[e.key];
    if (e.key === 'Escape') toggleMenu(false, true);
    else if (e.key === 'Tab') { toggleMenu(false); return; }
    else if (to === undefined) return;
    else if (leases[to]) leases[to].focus();
    e.preventDefault();
  };
  document.addEventListener('mousedown', function(e){
    if (!menu.hidden && !menu.parentNode.contains(e.target)) toggleMenu(false);
  });

  // New rows come in at the top. Whoever has scrolled down is reading, so the
  // row at the upper edge stays where it is.
  function keepPlace(pane, fill){
    var edge = pane.getBoundingClientRect().top, mark = null, was = 0;
    if (pane.scrollTop > 0) {
      [].some.call(pane.querySelectorAll('tr[data-key]'), function(tr){
        var box = tr.getBoundingClientRect();
        if (box.bottom <= edge) return false;
        mark = tr.getAttribute('data-key'); was = box.top;
        return true;
      });
    }
    fill();
    if (mark === null) return;
    [].some.call(pane.querySelectorAll('tr[data-key]'), function(tr){
      if (tr.getAttribute('data-key') !== mark) return false;
      pane.scrollTop += tr.getBoundingClientRect().top - was;
      return true;
    });
  }
  function choose(next){
    only = next;
    draw();
    $('jr-pane').scrollTop = 0;
  }
  function drawOnly(){
    var box = $('jr-only');
    box.hidden = !only;
    box.textContent = '';
    if (!only) return;
    box.appendChild(el('span', '', T.only + ' '));
    box.appendChild(el('strong', '', only.value));
    box.appendChild(document.createTextNode(' '));
    var b = el('button', 'jr-link', T.clear);
    b.type = 'button';
    b.onclick = function(){ choose(null); };
    box.appendChild(b);
  }

  var kinds = ['proxy','direct','blocked','other'];
  function sumRow(item, max){
    var tr = el('tr'), c = el('td');
    tr.setAttribute('data-key', item.name);
    if (item.rest) c.appendChild(el('span', '', item.name));
    else {
      var b = el('button', 'jr-link', item.name);
      b.type = 'button';
      b.onclick = function(){
        choose({ field: by, value: item.name });
        $('jr-groups').scrollIntoView({ block: 'nearest' });
      };
      c.appendChild(b);
      sub(c, (item.hosts > 1 ? T.hosts + ' ' + item.hosts + ', ' : '') + item.ports.join(', '));
    }
    tr.appendChild(c);
    c = el('td', 'jr-num tpm-num', String(item.total));
    c.setAttribute('data-th', sumHeads[1]);
    tr.appendChild(c);
    c = el('td', 'jr-share');
    var bar = el('div', 'jr-bar');
    bar.style.width = 100 * item.total / max + '%';
    kinds.forEach(function(k){
      if (!item[k]) return;
      var seg = el('i', 'jr-k-' + k);
      seg.style.flex = item[k] + ' 1 0';
      seg.title = T.kinds[k] + ': ' + item[k];
      bar.appendChild(seg);
    });
    c.appendChild(bar);
    tr.appendChild(c);
    kinds.forEach(function(k){
      var n = el('td', 'jr-num tpm-num', item[k] ? String(item[k]) : '');
      n.setAttribute('data-th', T.kinds[k]);
      tr.appendChild(n);
    });
    return tr;
  }
  var sumHeads = [].map.call(document.querySelectorAll('.jr-sum th'), function(th){ return th.textContent; });
  function drawSummary(){
    var s = data.summary || {}, list = Array.isArray(s.resources) ? s.resources : [];
    $('jr-summary').hidden = !list.length;
    if (!list.length) return;
    $('jr-period').textContent = T.period.replace('%d', s.total).replace('%s', clock(s.from)).replace('%s', clock(s.to)) + '.';
    var found = Object.create(null), items = [];
    list.forEach(function(r){
      var name = r[by], item = found[name];
      if (!item) {
        item = found[name] = { name: name, hosts: 0, total: 0, proxy: 0, direct: 0, blocked: 0, other: 0, ports: [] };
        items.push(item);
      }
      item.hosts++;
      item.total += r.total;
      kinds.forEach(function(k){ item[k] += r[k]; });
      (Array.isArray(r.ports) ? r.ports : []).forEach(function(p){
        if (item.ports.length < 6 && item.ports.indexOf(p) < 0) item.ports.push(p);
      });
    });
    items.sort(function(a, b){ return b.total - a.total || (a.name < b.name ? -1 : 1); });
    var max = items[0].total, body = document.createDocumentFragment();
    items.forEach(function(item){ body.appendChild(sumRow(item, max)); });
    if (s.rest) {
      s.rest.rest = true;
      s.rest.name = T.rest + ' ' + s.rest.count;
      body.appendChild(sumRow(s.rest, Math.max(max, s.rest.total)));
    }
    keepPlace($('jr-sum-rows').closest('.jr-pane'), function(){
      $('jr-sum-rows').textContent = '';
      $('jr-sum-rows').appendChild(body);
    });
  }
  [].forEach.call(document.querySelectorAll('#jr-by button'), function(b){
    b.onclick = function(){
      by = b.getAttribute('data-by');
      [].forEach.call(b.parentNode.children, function(o){ o.setAttribute('aria-pressed', o === b ? 'true' : 'false'); });
      if (data) drawSummary();
    };
  });

  function draw(){
    drawOnly();
    var rows = data.rows.filter(function(r){ return !only || r[only.field] === only.value; }), counts = { all: rows.length };
    rows.forEach(function(r){ counts[r.group] = (counts[r.group] || 0) + 1; });
    var bar = $('jr-groups'), focused = document.activeElement && document.activeElement.getAttribute('data-group');
    bar.textContent = '';
    order.forEach(function(g){
      var b = el('button', '', T.groups[g] + ' ' + (counts[g] || 0));
      b.type = 'button';
      b.setAttribute('data-group', g);
      b.setAttribute('aria-pressed', g === group ? 'true' : 'false');
      b.onclick = function(){ group = g; draw(); $('jr-pane').scrollTop = 0; };
      bar.appendChild(b);
      if (g === focused) b.focus();
    });
    var body = document.createDocumentFragment(), shown = 0;
    rows.forEach(function(r){
      if (group !== 'all' && r.group !== group) return;
      shown++;
      var tr = el('tr');
      tr.setAttribute('data-key', [r.time, r.proto, r.src, r.sport, r.dst, r.dport].join('|'));
      var t = el('td', 'jr-time tpm-num', clock(r.time));
      if (r.count > 1) sub(t, T.packets + ' ' + r.count);
      tr.appendChild(t);
      var s = el('td');
      s.appendChild(el('span', addrClass(r.src), addr(r.src, r.sport)));
      sub(s, cfg.names[r.src] || '');
      if (r.mac) s.title = r.mac;
      tr.appendChild(s);
      var d = el('td');
      if (r.host && r.host !== r.dst) {
        d.appendChild(el('div', '', r.host));
        d.appendChild(el('span', addrClass(r.dst), addr(r.dst, r.dport)));
        d.appendChild(el('span', 'jr-sub', ' ' + r.proto));
      } else {
        d.appendChild(el('span', addrClass(r.dst), addr(r.dst, r.dport)));
        d.appendChild(el('span', 'jr-sub', ' ' + r.proto));
      }
      var add = el('a', 'jr-sub', T.add_to_list);
      add.href = '?tab=resources&add=' + encodeURIComponent(r.host || r.dst);
      d.appendChild(document.createTextNode(' ')); d.appendChild(add);
      tr.appendChild(d);
      tr.appendChild(routerCell(r));
      tr.appendChild(engineCell(r));
      [].forEach.call(tr.children, function(td, i){ td.setAttribute('data-th', heads[i]); });
      body.appendChild(tr);
    });
    keepPlace($('jr-pane'), function(){
      $('jr-rows').textContent = '';
      $('jr-rows').appendChild(body);
    });
    $('jr-pane').hidden = !data.active && !data.rows.length;
    $('jr-empty').hidden = shown > 0;
    $('jr-empty').textContent = data.rows.length ? T.nothing : T.empty;
  }
  function status(){
    if (!data.active) return wasActive ? T.ended : T.stopped;
    var left = Math.max(0, data.until - data.now), s = left % 60;
    return T.running + ' ' + Math.floor(left / 60) + ':' + (s < 10 ? '0' : '') + s;
  }
  var last = '', cleared = 0;
  function show(next){
    if (next) {
      if (!Array.isArray(next.rows)) next.rows = [];
      next.rows.forEach(function(r){ r.name = r.resource; });
      data = next;
      $('jr-status').textContent = status();
      $('jr-clear').hidden = !data.rows.length;
      // Redrawing an unchanged table would drop the user's text selection.
      var key = JSON.stringify(data.rows) + data.active;
      if (key !== last) { last = key; draw(); drawSummary(); }
    } else {
      $('jr-status').textContent = T.lost;
    }
    if (!next || next.active) setTimeout(poll, 2000);
  }
  function poll(){
    if (document.hidden) { setTimeout(poll, 2000); return; }
    var x = new XMLHttpRequest(), asked = cleared;
    x.open('GET', cfg.url + '?_=' + Date.now(), true);
    x.timeout = 10000;
    x.onloadend = function(){
      var next = null;
      try { if (x.status === 200) next = JSON.parse(x.responseText); } catch (e) {}
      // Read before the journal was cleared: these rows are gone already.
      if (asked !== cleared) { setTimeout(poll, 0); return; }
      show(next);
    };
    x.send();
  }
  $('jr-clear').onclick = function(){
    var b = this, x = new XMLHttpRequest();
    b.disabled = true;
    x.open('POST', cfg.url, true);
    x.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    x.timeout = 10000;
    x.onloadend = function(){
      b.disabled = false;
      if (x.status !== 200) { $('jr-status').textContent = T.clear_failed; return; }
      cleared++;
      only = null;
      group = 'all';
      data.rows = [];
      data.summary = {};
      last = '';
      b.hidden = true;
      draw();
      drawSummary();
    };
    x.send('clear=1&token=' + encodeURIComponent(cfg.token));
  };
  show(cfg.first);
})();
</script>]] })
  end
end

return { render = render }
