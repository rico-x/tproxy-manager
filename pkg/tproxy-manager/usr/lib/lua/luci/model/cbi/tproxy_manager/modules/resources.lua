-- The tab "Resource routing". The page keeps the settings while they are edited; the
-- router gets them only through the buttons "Check" and "Prepare a trial".
local cbi = require "luci.cbi"

local M = {}

local function ui_texts(_)
  return {
    on = _("Works"), off = _("Off"), broken = _("Does not work completely"),
    rules = _("Rules"), lists = _("Lists"), devices = _("Devices"), profiles = _("Profiles of zapret2"),
    rules_hint = _("The first rule that matches decides. A rule \"only through the proxy\" always goes before the others, and what your engine config blocks stays blocked. What no rule matches goes as before."),
    lists_hint = _("Names, addresses and GEO categories. One list can be used by several rules."),
    devices_hint = _("Without devices a rule works for everyone behind TPROXY."),
    profiles_hint = _("How zapret2 changes the first packets of a connection. The program is the zapret2 installed on the router."),
    add_rule = _("Add a rule"), add_list = _("Add a list"), add_device = _("Add a device"), add_profile = _("Add a profile"),
    edit = _("Edit"), remove = _("Delete"), up = _("Move up"), down = _("Move down"), save = _("OK"), cancel = _("Cancel"),
    name = _("Name"), list = _("List"), device = _("Devices"), mode = _("What to do"), profile = _("Profile"), scope = _("Where decided"), limits = _("Only for"),
    everyone = _("all devices"), entries = _("Entries"), used = _("Used by"), actions = _("Actions"), number = "#", on_col = _("On"),
    direct = _("Directly"), zapret = _("Only through zapret2"), zapret_proxy = _("Zapret2, the proxy in reserve"), proxy = _("Only through the proxy"),
    direct_hint = _("Out through the provider, unchanged. If that does not work, the connection fails."),
    zapret_hint = _("Out through the provider with the profile. Without the handler the connection is refused: nothing goes unprocessed or through the proxy."),
    zapret_proxy_hint = _("With the profile while it works, otherwise new connections go through the proxy."),
    proxy_hint = _("Always through the proxy. Without it the connection is refused."),
    exposes = _("The resource will see the address of your provider."),
    proto = _("Protocol"), family = _("Address family"), any = _("any"),
    early = _("Decide before TPROXY, by address"),
    early_hint = _("The traffic does not enter the local engine at all. Only for networks that belong to this resource alone: name them in the list as dedicated."),
    unblocked = _("I confirm that these addresses carry nothing that must be blocked or go through the proxy"),
    in_router = _("before TPROXY"), in_either = _("before TPROXY or in the engine"), in_engine = _("in the engine"),
    entries_label = _("One entry in a line"),
    entries_hint = _("example.com is this name only; domain:example.com adds its subdomains; also keyword:, regexp:, geosite:NAME, geoip:NAME, addresses and networks. ! in front takes an entry out of the list."),
    dedicated = _("Dedicated networks"), dedicated_hint = _("Networks that carry only this resource, needed for decisions before TPROXY. * means that every address of the list is dedicated."),
    dns = _("Also take addresses of these names from the DNS of this router"),
    dns_hint = _("For decisions before TPROXY, only within the dedicated networks and only while the answer is valid. When a rule above goes by names or the config of Xray blocks something, the engine decides by the name instead. A client with a DNS of its own goes the usual way through the engine. Needs the package ucode-mod-socket."),
    read_text = _("Check the text"), result = _("Accepted: %a. Repeated: %r. Not supported: %u. Wrong: %w."),
    line = _("Line"), skip_bad = _("Leave out the lines that were not accepted"), file = _("Take from a file"),
    addresses = _("Addresses"), macs = _("MAC addresses"),
    macs_hint = _("A MAC address stays with the device when its lease changes and covers its IPv6 addresses too. Some phones change it for each network."),
    clients = _("Devices the router knows"), pick = _("Add"), lease = _("lease"), until_ = _("until"), now = _("Addresses now"),
    args = _("Options of nfqws2"), args_hint = _("Only --payload, --out-range, --blob and --lua-desync."), known = _("Strategies that helped links of the Watchdog"),
    tcp = _("TCP (TLS and HTTP)"), udp = _("UDP (QUIC)"), protocols = _("Handles"),
    in_use = _("It is used by: %s. Choose something else there first."), no_lists = _("Add a list first."), no_profiles = _("Add a profile first."),
    empty = _("Nothing here yet."), choose = _("Choose"), need_name = _("Enter a name."),
    enabled = _("Resource routing is on"), check = _("Check"), prepare = _("Prepare a trial"), discard = _("Discard the changes"),
    changed = _("There are changes that the router does not have yet."), kept = _("Changes of this page that were not applied are shown again."),
    checked = _("These settings can be applied. Nothing is changed yet."), diff = _("Changes"), notes = _("Please note"),
    networks = _("networks"), names_ = _("names"), working = _("One moment…"), failed = _("The router did not answer. Nothing was changed."),
    why = _("Why this way?"), why_hint = _("A forecast by the settings on this page. Nothing is sent."),
    client = _("Client"), address = _("Address"), host = _("Name, if it is known"), ask = _("Show"),
    ask_delete = _("Delete \"%s\"?"), no_zapret = _("zapret2 is not installed in /opt/zapret2: profiles cannot work."),
    auto = _("Checks and return"), auto_hint = _("For rules with a reserve. Without a check a rule still uses its reserve when the handler stops."),
    check_url = _("Address to check"), check_hint = _("An address of this resource that answers without signing in, without parameters. It is asked through zapret2 and, when that fails, through the proxy."),
    check_status = _("Expected status"), check_marker = _("Text in the right answer"),
    check_tcp = _("The check asks over TCP and says nothing about UDP (QUIC): only new TCP connections move to the reserve and back by it. UDP uses the reserve when the handler stops or when you choose it."),
    check_udp = _("This rule is for UDP only and a check over TCP says nothing about it: there are no regular checks here. The rule still uses its reserve when the handler stops or when you choose it."),
    part = _("TCP only, UDP goes through the profile"),
    test = _("Check this rule regularly"), comeback = _("Return to the profile by itself"),
    probes_on = _("Allow regular checks"), probes_hint = _("At most 12 requests in 15 minutes for the whole router, and only for rules with a check. Off: nothing is asked in the background."),
    comeback_on = _("Allow rules to return to their profile by themselves"),
    comeback_hint = _("After two successful checks and five minutes on the reserve. Off: the page only says that the profile works again."),
    stats_on = _("Count the traffic"), stats_hint = _("In memory only, for a day at most, gone after a restart. Nothing is sent anywhere."),
    names_on = _("Show the names of resources"), names_hint = _("Xray then writes the names of visited sites to the system log of the router. Without this there are addresses only and no recommendations."),
    now_ = _("Now"), w_profile = _("through the profile"), w_reserve = _("on the reserve"), w_refused = _("refused: no handler"),
    why_failed = _("the resource failed twice"), why_handler = _("the handler does not run"), why_manual = _("your choice"),
    not_set = _("not switched yet, trying again"), ready = _("the profile works again"), hold = _("it failed again after returning twice: return it by hand"), paused = _("no return for %s min"),
    next_check = _("next check in %s min"), to_reserve = _("Use the reserve"), to_profile = _("Return to the profile"),
    traffic = _("Traffic"), hour = _("Last hour"), day = _("Up to 24 hours"), way = _("Way"), down_ = _("Received"), up_ = _("Sent"), sessions = _("Connections"), resource = _("Resource"), rule = _("Rule"),
    traffic_hint = _("Bytes of packets between the clients and the router, headers included. Every connection is counted once, by the way it really went."),
    y_direct = _("Directly by a rule"), y_zapret = _("Through zapret2"), y_proxy = _("Through the proxy"), y_engine_direct = _("Directly by the engine config"),
    y_block = _("Blocked"), y_outside = _("Past TPROXY"), y_unknown = _("Way not known"), y_tunnel = _("Tunnel to the server, outside"),
    tunnel_hint = _("The tunnel is measured on the other side of the router. It holds the same data once more, encrypted: do not add it to the rest."),
    tunnel_port = _("The server is given by name, so its connections are told by the port alone."),
    partial = _("Counted for %s min only."), blind = _("The table of connections of the kernel cannot be read for %s min: what is shown is from before."), lost = _("There were more connections than can be counted: some are missing."), no_acct = _("The kernel does not count bytes (nf_conntrack_acct is 0). This setting is not changed from here."),
    uncounted = _("The traffic is not counted because of an error, see the system log."), no_names = _("Names are off: resources are shown by address."), waiting = _("No data yet."),
    other_engine = _("Only Xray tells which way it has chosen. With another engine the way of what went into the engine is not known."),
    others = _("others together"), unknown_name = _("unknown"), more = _("and %s more"), clear = _("Clear the history"),
    advice = _("Worth checking"), advice_hint = _("Resources that took at least 50 MiB through the proxy in three connections or more and have no rule that demands it. This is a reason to check, not a promise."),
    try_ = _("Check variants"), hide = _("Hide"), hidden = _("Hidden: %s"), unhide = _("Show again"), proved = _("The profile \"%s\" was proved by a check of this resource on this line."), create = _("Make a rule"),
    variants = _("Check variants for a resource"), variants_hint = _("Asks one address through the proxy, then in the ways you allow, and stops at the first that works twice. At most 12 requests, a minute and 2 MiB. No rule is changed."),
    direct_too = _("Also try directly, without zapret2"), agree = _("The resource may see the address of my provider"), start = _("Start the check"), stop = _("Stop"), running = _("A check is running…"),
    o_direct = _("It works directly, zapret2 is not needed."), o_profile = _("The profile \"%s\" works: two new connections in a row."), o_none = _("None of the tried ways works; through the proxy it does."),
    o_control = _("The resource does not give the expected answer through the proxy either: nothing can be said about the rest."), o_unsure = _("Not enough data."), o_cancelled = _("Stopped."),
    r_budget = _("the limit of requests or time is used up"), r_protected = _("a rule demands the proxy for this resource"), r_closed_address = _("the name leads to a private address or to the router"), r_no_address = _("the name has no address"),
    r_running = _("another check is still going on"), r_trial = _("a trial of settings is going on"), r_watchdog = _("the Watchdog is working"), r_memory = _("too little free memory"), r_no_candidates = _("there are no profiles for TCP"), r_no_control = _("there is no way through the proxy to compare with"),
    r_network = _("no connection"), r_other = _("another answer than expected"), r_limited = _("the resource limits the number of requests"), r_login = _("the resource wants a sign-in"), r_unproved = _("the packets were not seen on the way"), r_ok = _("works"),
    ms = _("ms"),
    add_to = _("Add %s to the list"), add_new = _("a new list"), interfaces = _("The rules work for clients of these interfaces: %s"),
  }
end

function M.render(ctx)
  local _, pcdata = ctx._, ctx.pcdata
  local view = require "tproxy_manager.resource_view"
  local section = ctx.m:section(cbi.SimpleSection)
  local dv = section:option(cbi.DummyValue, "_resources"); dv.rawhtml = true
  function dv.cfgvalue()
    local function data(value) return (ctx.jsonc.stringify(value):gsub("<", "\\u003c")) end
    local add = ctx.fval("add")
    return table.concat({ [[
<style>
#rr h3{margin:var(--tpm-4) 0 var(--tpm-1)}
#rr .hint{color:var(--tpm-muted);font-size:var(--tpm-fs-meta);max-width:var(--tpm-measure-text)}
#rr table{width:100%;border-collapse:collapse}
#rr th,#rr td{border:1px solid var(--tpm-line);padding:.35rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
#rr th{background:var(--tpm-surface);color:inherit}
#rr td.act{white-space:nowrap}
#rr table[data-kind=policies] th:nth-child(-n+2){white-space:nowrap}
#rr .msg li,#rr li{color:inherit}
#rr .tpm-tablewrap{margin:var(--tpm-1) 0 var(--tpm-2)}
#rr tr.off td:not(.act){opacity:.6}
#rr .form{border:1px solid var(--tpm-line);border-radius:.5rem;padding:var(--tpm-3);margin:var(--tpm-2) 0;max-width:var(--tpm-measure-text)}
#rr .row{margin:0 0 var(--tpm-3)}
#rr .row>label.t,#rr .row>.t{display:block;font-weight:600;margin-bottom:var(--tpm-1)}
#rr input[type=text],#rr select{width:100%;max-width:var(--tpm-measure-form);box-sizing:border-box}
#rr textarea{width:100%;box-sizing:border-box;font-family:var(--tpm-mono);font-size:var(--tpm-fs-code)}
#rr .opt{display:flex;gap:var(--tpm-2);align-items:flex-start;margin:var(--tpm-1) 0}
#rr .opt input{margin-top:.2rem;flex:none}
#rr .bar{position:sticky;bottom:0;background:var(--background-color-high,Canvas);border-top:1px solid var(--tpm-line);padding:var(--tpm-2) 0;margin-top:var(--tpm-4);z-index:2}
#rr ul{margin:var(--tpm-1) 0 var(--tpm-1) 1.2rem}
#rr .msg.warn{border-color:var(--tpm-warn);color:var(--tpm-warn)}
#rr [hidden]{display:none!important}
</style>
<div id="rr"><noscript><div class="msg err">]], pcdata(_("This page needs JavaScript. From a console: /usr/libexec/tproxy-manager/resources")), [[</div></noscript></div>
<script type="application/json" id="rr-data">]], data({ state = view.state(_), t = ui_texts(_), add = add ~= "" and add or nil,
      url = ctx.disp.build_url("admin", "network", "tproxy_manager_resources"), token = tostring(ctx.disp.context.authtoken or "") }), [=[</script>
<script>
(function(){
  var D = JSON.parse(document.getElementById('rr-data').textContent), S = D.state, T = D.t, root = document.getElementById('rr');
  var KEY = 'tpm-resources-draft', C, saved, open = null, busy = false;
  var KINDS = ['lists', 'devices', 'profiles', 'policies'], ID = { lists: 'l', devices: 'd', profiles: 'p', policies: 'r' };
  function arr(v){ return Array.isArray(v) ? v : []; }
  function copy(v){ return JSON.parse(JSON.stringify(v)); }
  // An empty Lua table reaches the page as an object.
  function clean(c){
    KINDS.forEach(function(k){ c[k] = arr(c[k]); });
    c.lists.forEach(function(l){ l.entries = arr(l.entries); l.dedicated = arr(l.dedicated); });
    c.devices.forEach(function(d){ d.addresses = arr(d.addresses); d.macs = arr(d.macs); });
    return c;
  }
  function el(tag, attrs, kids){
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function(k){
      var v = attrs[k];
      if (v === undefined || v === null || v === false) return;
      if (k === 'on') Object.keys(v).forEach(function(n){ e.addEventListener(n, v[n]); });
      else if (k === 'value' || k === 'checked' || k === 'disabled') e[k] = v;
      else e.setAttribute(k, v);
    });
    [].concat(kids === undefined ? [] : kids).forEach(function(k){ if (k !== null && k !== undefined && k !== false) e.appendChild(typeof k === 'object' ? k : document.createTextNode(String(k))); });
    return e;
  }
  function button(label, fn, style, more){
    var a = { type: 'button', 'class': 'cbi-button ' + (style || 'cbi-button-action'), on: { click: fn } };
    Object.keys(more || {}).forEach(function(k){ a[k] = more[k]; });
    return el('button', a, label);
  }
  function by(kind, id){ return C[kind].filter(function(x){ return x.id === id; })[0]; }
  function users(kind, id){
    var key = { lists: 'list', devices: 'device', profiles: 'profile' }[kind];
    var out = C.policies.filter(function(p){ return p[key] === id; }).map(function(p){ return p.name; });
    if (kind === 'lists') C.lists.forEach(function(l){ if (l.entries.indexOf('include:' + id) >= 0) out.push(l.name); });
    return out;
  }
  function short(entry){ return entry.replace(/^(!?)full:/, '$1'); }

  // ---- the settings while they are edited
  function dirty(){ return JSON.stringify(C) !== saved; }
  function keep(){
    window.__xray_dirty = dirty();
    try { if (dirty()) sessionStorage.setItem(KEY, JSON.stringify({ rev: S.rev, config: C })); else sessionStorage.removeItem(KEY); } catch (e) {}
  }
  function changed(){ keep(); answer.textContent = ''; draw(); }

  // ---- questions to the router
  function send(act, more, done){
    if (busy) return;
    busy = true; bar();
    var f = new FormData();
    f.append('token', D.token); f.append('act', act);
    Object.keys(more || {}).forEach(function(k){ if (k !== 'text') f.append(k, more[k]); });
    if (more && more.text !== undefined) f.append('text', new Blob([more.text]), 'text');
    if (act !== 'import') f.append('config', new Blob([JSON.stringify(C)]), 'config');
    var x = new XMLHttpRequest();
    x.open('POST', D.url, true); x.timeout = 60000;
    x.onloadend = function(){
      var r = null;
      busy = false; bar();
      try { r = JSON.parse(x.responseText); } catch (e) {}
      done(r || { errors: [T.failed] });
    };
    x.send(f);
  }
  function lines(items, of){ return el('ul', {}, items.map(function(i){ return el('li', {}, of ? of(i) : i); })); }
  function msg(level, title, more){ return el('div', { 'class': 'msg ' + level, style: 'white-space:normal' }, [title ? el('strong', {}, title) : null].concat(more || [])); }
  var SIGN = { '+': '+', '-': '−', '~': '≠' };
  function say(r, title){
    answer.textContent = '';
    if (arr(r.errors).length) answer.appendChild(msg('err', '', lines(r.errors)));
    else if (title) answer.appendChild(msg('trial', title));
    if (arr(r.diff).length) answer.appendChild(el('details', { open: '' }, [el('summary', {}, T.diff), lines(r.diff, function(d){ return SIGN[d[0]] + ' ' + d[1]; })]));
    if (arr(r.warnings).length) answer.appendChild(msg('warn', T.notes, lines(r.warnings)));
    if (r.counted) answer.appendChild(lines(Object.keys(r.counted).map(function(id){
      var c = r.counted[id], p = by('policies', id);
      return (p ? p.name : id) + ': IPv4 ' + c.v4 + ', IPv6 ' + c.v6 + ' ' + T.networks + ', ' + c.names + ' ' + T.names_;
    })));
    answer.scrollIntoView({ block: 'nearest' });
  }

  // ---- forms
  var N = 0;
  function row(label, field, hint){
    var id = 'rr-f' + (++N), kids = [el(field.length ? 'div' : 'label', { 'class': 't', 'for': field.length ? null : id }, label)];
    if (!field.length || field.tagName) { field.id = field.id || id; kids[0] = el('label', { 'class': 't', 'for': field.id }, label); kids.push(field); }
    else kids = kids.concat(field);
    if (hint) kids.push(el('div', { 'class': 'hint' }, hint));
    return el('div', { 'class': 'row' }, kids);
  }
  function text(value, more){ var a = { type: 'text', value: value || '', autocomplete: 'off' }; Object.keys(more || {}).forEach(function(k){ a[k] = more[k]; }); return el('input', a); }
  function area(value, rows){ return el('textarea', { rows: rows || 6, spellcheck: 'false', value: value || '' }); }
  function select(value, items){
    var s = el('select', {}, items.map(function(i){ return el('option', { value: i[0] }, i[1]); }));
    s.value = value || ''; return s;
  }
  function option(type, name, value, checked, label, hint){
    var id = 'rr-f' + (++N), input = el('input', { type: type, name: name, value: value, checked: checked, id: id });
    return { input: input, node: el('div', { 'class': 'opt' }, [input, el('div', {}, [el('label', { 'for': id }, label), hint ? el('div', { 'class': 'hint' }, hint) : null])]) };
  }
  function words(value){ return value.split(/[\s,]+/).filter(Boolean); }

  function finish(kind, item, fields, box){
    if (!fields.name) { box.querySelector('[data-err]').textContent = T.need_name; return; }
    var target = item || { id: ID[kind] + C.next++ };
    Object.keys(fields).forEach(function(k){ if (fields[k] === undefined || fields[k] === '' || fields[k] === false) delete target[k]; else target[k] = fields[k]; });
    if (!item) C[kind].push(target);
    open = null; changed();
  }
  function form(kind, item, rows, collect){
    var box = el('div', { 'class': 'form', role: 'group', 'aria-label': item ? item.name : T['add_' + { lists: 'list', devices: 'device', profiles: 'profile', policies: 'rule' }[kind]] }, rows);
    function save(){ var f = collect(box); if (f) finish(kind, item, f, box); }
    box.appendChild(el('div', { 'class': 'tpm-svc-hint', 'data-err': '', role: 'alert', style: 'color:var(--tpm-bad)' }));
    box.appendChild(el('div', { 'class': 'inline-row' }, [button(T.save, save, 'cbi-button-apply', { 'data-ok': '' }), button(T.cancel, function(){ open = null; draw(); }, 'cbi-button-reset')]));
    // Enter must not send the form of the page around.
    box.addEventListener('keydown', function(e){ if (e.key === 'Enter' && e.target.tagName === 'INPUT') { e.preventDefault(); save(); } if (e.key === 'Escape') { open = null; draw(); } });
    return box;
  }
  var FORM = {
    lists: function(item){
      var name = text(item && item.name, { maxlength: 100 }), entries = area(item ? item.entries.map(short).join('\n') : (open.text || ''), 10), ded = text(item && item.dedicated.join(' '));
      var dns = option('checkbox', '', '1', item && item.dns, T.dns, T.dns_hint);
      var parsed = item ? { entries: item.entries } : null, out = el('div', { 'aria-live': 'polite' }), skip = null;
      var file = el('input', { type: 'file', accept: '.txt,.lst,text/plain', on: { change: function(){
        var r = new FileReader();
        if (!file.files[0]) return;
        r.onload = function(){ entries.value += (entries.value && !/\n$/.test(entries.value) ? '\n' : '') + r.result; stale(); read(); };
        r.readAsText(file.files[0]);
      } } });
      function stale(){ parsed = null; skip = null; out.textContent = ''; }
      function read(then){
        send('import', { text: entries.value }, function(r){
          out.textContent = '';
          if (arr(r.errors).length) { out.appendChild(msg('err', '', lines(r.errors))); return; }
          parsed = r;
          out.appendChild(el('div', { 'data-result': '' }, T.result.replace('%a', r.accepted).replace('%r', r.repeated).replace('%u', r.unsupported).replace('%w', r.wrong)));
          if (arr(r.bad).length) {
            out.appendChild(lines(r.bad, function(b){ return T.line + ' ' + b[0] + ': ' + b[1] + ' — ' + b[2]; }));
            skip = option('checkbox', '', '1', false, T.skip_bad); out.appendChild(skip.node);
          } else if (then) then();
        });
      }
      entries.addEventListener('input', stale);
      return form('lists', item, [row(T.name, name), row(T.entries_label, entries, T.entries_hint),
        el('div', { 'class': 'row inline-row' }, [button(T.read_text, function(){ read(); }, null, { 'data-read': '' }), el('label', {}, [T.file + ' ', file])]), out,
        row(T.dedicated, ded, T.dedicated_hint), dns.node], function(box){
        if (!parsed) { read(function(){ box.querySelector('[data-ok]').click(); }); return null; }
        if (skip && !skip.input.checked) { skip.input.focus(); return null; }
        return { name: name.value.trim(), entries: arr(parsed.entries), dedicated: words(ded.value), dns: dns.input.checked };
      });
    },
    devices: function(item){
      var name = text(item && item.name, { maxlength: 100 }), addresses = area(item && item.addresses.join('\n'), 3), macs = area(item && item.macs.join('\n'), 3);
      var known = el('table', { 'class': 'tpm-cards' }, [el('thead', {}, el('tr', {}, [T.name, 'MAC', T.now, ''].map(function(h){ return el('th', {}, h); }))), el('tbody', {}, arr(S.clients).map(function(c){
        return el('tr', {}, [el('td', { 'data-th': T.name }, c.name || '—'), el('td', { 'data-th': 'MAC' }, c.mac),
          el('td', { 'data-th': T.now }, [c.lease ? c.lease + ' (' + T.lease + (c.ends ? ' ' + T.until_ + ' ' + new Date(c.ends * 1000).toLocaleString() : '') + ') ' : '', arr(c.addresses).filter(function(a){ return a !== c.lease; }).join(' ')]),
          el('td', {}, button(T.pick, function(){ if (words(macs.value).indexOf(c.mac) < 0) macs.value += (macs.value && !/\n$/.test(macs.value) ? '\n' : '') + c.mac; if (!name.value) name.value = c.name; }))]);
      }))]);
      return form('devices', item, [row(T.name, name), row(T.macs, macs, T.macs_hint), row(T.addresses, addresses),
        el('details', { 'class': 'row' }, [el('summary', {}, T.clients), arr(S.clients).length ? el('div', { 'class': 'tpm-tablewrap' }, known) : T.empty])], function(){
        return { name: name.value.trim(), addresses: words(addresses.value), macs: words(macs.value.toLowerCase()) };
      });
    },
    profiles: function(item){
      var name = text(item && item.name, { maxlength: 100 }), args = area(item && item.args, 4);
      var tcp = option('checkbox', '', '1', !item || item.tcp, T.tcp), udp = option('checkbox', '', '1', item && item.udp, T.udp);
      var known = arr(S.strategies).length ? select('', [['', T.choose]].concat(S.strategies.map(function(s){ return [s, s]; }))) : null;
      if (known) known.addEventListener('change', function(){ if (known.value) args.value = known.value; });
      return form('profiles', item, [row(T.name, name), row(T.args, args, T.args_hint), known ? row(T.known, known) : null, row(T.protocols, [tcp.node, udp.node])], function(){
        return { name: name.value.trim(), args: args.value.trim().replace(/\s+/g, ' '), tcp: tcp.input.checked, udp: udp.input.checked };
      });
    },
    policies: function(item){
      var p = item || { mode: 'proxy', on: true, proto: 'any', family: 'any', list: open.list || (C.lists[0] || {}).id };
      function pick(kind, value, none){ return select(value, (none ? [['', none]] : []).concat(C[kind].map(function(x){ return [x.id, x.name]; }))); }
      var name = text(p.name, { maxlength: 100 }), list = pick('lists', p.list), device = pick('devices', p.device, T.everyone), profile = pick('profiles', p.profile, T.choose);
      var modes = ['proxy', 'zapret_proxy', 'zapret', 'direct'].map(function(m){ return option('radio', 'rr-mode', m, p.mode === m, T[m], T[m + '_hint'] + (m === 'proxy' ? '' : ' ' + T.exposes)); });
      var proto = select(p.proto, [['any', T.any], ['tcp', 'TCP'], ['udp', 'UDP']]), family = select(String(p.family), [['any', T.any], ['4', 'IPv4'], ['6', 'IPv6']]);
      var early = option('checkbox', '', '1', p.early, T.early, T.early_hint), sure = option('checkbox', '', '1', p.unblocked, T.unblocked);
      function mode(){ return modes.filter(function(m){ return m.input.checked; })[0].input.value; }
      var c = p.check || {}, url = text(c.url, { placeholder: 'https://example.com/' }), code = text(String(c.status || 200), { inputmode: 'numeric' }), marker = text(c.marker);
      var test = option('checkbox', '', '1', p.test, T.test), comeback = option('checkbox', '', '1', p.comeback, T.comeback);
      var about = el('div', { 'class': 'hint', 'data-check': '' });
      function udp(){ var z = by('profiles', profile.value); return proto.value === 'udp' || !!z && !z.tcp; }
      var checkRow = el('details', { 'class': 'row', open: p.check ? '' : null }, [el('summary', {}, T.auto), el('div', { 'class': 'hint' }, T.auto_hint), row(T.check_url, url, T.check_hint), row(T.check_status, code), row(T.check_marker, marker), about, test.node, comeback.node]);
      var profileRow = row(T.profile, profile), earlyRow = el('div', { 'class': 'row' }, [early.node, sure.node]);
      function show(){
        profileRow.hidden = mode().indexOf('zapret') !== 0; checkRow.hidden = mode() !== 'zapret_proxy'; earlyRow.hidden = mode() === 'proxy'; sure.node.hidden = !early.input.checked;
        about.textContent = udp() ? T.check_udp : T.check_tcp; test.node.hidden = comeback.node.hidden = udp();
      }
      modes.concat([early]).forEach(function(m){ m.input.addEventListener('change', show); });
      [proto, profile].forEach(function(s){ s.addEventListener('change', show); });
      show();
      return form('policies', item, [row(T.name, name), row(T.list, list), row(T.device, device), row(T.mode, modes.map(function(m){ return m.node; })), profileRow,
        row(T.proto, proto), row(T.family, family), earlyRow, checkRow], function(box){
        var m = mode(), z = m.indexOf('zapret') === 0, e = m !== 'proxy' && early.input.checked;
        if (z && !profile.value) { box.querySelector('[data-err]').textContent = C.profiles.length ? T.choose + ': ' + T.profile : T.no_profiles; return null; }
        return { name: name.value.trim() || by('lists', list.value).name, on: p.on !== false, list: list.value, device: device.value, mode: m, profile: z ? profile.value : '',
          proto: proto.value, family: family.value === 'any' ? 'any' : Number(family.value), early: e, unblocked: e && sure.input.checked,
          check: m === 'zapret_proxy' && url.value.trim() ? { url: url.value.trim(), status: Number(code.value) || 200, marker: marker.value } : undefined,
          test: m === 'zapret_proxy' && !udp() && test.input.checked, comeback: m === 'zapret_proxy' && !udp() && comeback.input.checked };
      });
    }
  };

  // ---- tables
  function edit(kind, id, more){ open = more || {}; open.kind = kind; open.id = id; draw(); var f = root.querySelector('.form'); if (f) { f.scrollIntoView({ block: 'nearest' }); var i = f.querySelector('input,textarea,select'); if (i) i.focus(); } }
  function remove(kind, item){
    var used = users(kind, item.id);
    if (used.length) { answer.textContent = ''; answer.appendChild(msg('err', '', T.in_use.replace('%s', function(){ return used.join(', '); }))); answer.scrollIntoView({ block: 'nearest' }); return; }
    if (!confirm(T.ask_delete.replace('%s', function(){ return item.name; }))) return;
    C[kind] = C[kind].filter(function(x){ return x !== item; }); changed();
  }
  function move(i, by_){ var a = C.policies, x = a.splice(i, 1)[0]; a.splice(i + by_, 0, x); changed(); }
  function acts(kind, item, more){ return el('td', { 'class': 'act' }, [el('div', { 'class': 'inline-row' }, (more || []).concat([button(T.edit, function(){ edit(kind, item.id); }), button(T.remove, function(){ remove(kind, item); }, 'cbi-button-remove')]))]); }
  function table(kind, heads, rows, add, hint, blocked){
    var out = [el('h3', {}, T[{ policies: 'rules' }[kind] || kind]), el('div', { 'class': 'hint' }, hint)];
    out.push(rows.length ? el('div', { 'class': 'tpm-tablewrap' }, el('table', { 'class': 'tpm-cards', 'data-kind': kind }, [el('thead', {}, el('tr', {}, heads.map(function(h){ return el('th', {}, h); }))), el('tbody', {}, rows)])) : el('p', {}, T.empty));
    if (open && open.kind === kind) out.push(FORM[kind](open.id ? by(kind, open.id) : null));
    else out.push(el('p', {}, [button(add, function(){ edit(kind); }, 'cbi-button-add', { disabled: !!blocked, 'data-add': kind }), blocked ? ' ' + blocked : null]));
    return out;
  }
  function td(label, value){ return el('td', { 'data-th': label }, value); }
  function minutes(s){ return Math.max(1, Math.round(s / 60)); }
  function live(p){
    var r = S.live && S.live.rules && S.live.rules[p.id];
    if (!r) return null;
    var words = [T['w_' + r.way]], kids;
    if (r.way === 'reserve') words[0] += ': ' + T['why_' + r.reason];
    if (r.part) words.push(T.part);
    if (r.set === false) words.push(T.not_set);
    if (r.ready) words.push(T.ready);
    if (r.hold) words.push(T.hold); else if (r.pause) words.push(T.paused.replace('%s', minutes(r.pause)));
    if (r.next !== undefined) words.push(T.next_check.replace('%s', minutes(r.next)));
    kids = [T.now_ + ': ' + words.join('; ')];
    if (p.mode === 'zapret_proxy') {
      var to = r.way === 'reserve' ? 'profile' : 'reserve';
      kids.push(' ', el('a', { href: '#', role: 'button', 'data-way': to, on: { click: function(e){ e.preventDefault(); send('way', { name: p.id, way: to }, reload); } } }, T['to_' + to]));
    }
    return el('div', { 'class': 'hint', 'data-live': r.way }, kids);
  }
  function reload(r){ if (arr(r.errors).length) say(r); else setTimeout(fresh, 2500); }
  // What the router knows now; the settings on the page stay as they are.
  function fresh(){
    var x = new XMLHttpRequest();
    x.open('GET', D.url, true); x.timeout = 20000;
    x.onload = function(){
      var n; try { n = JSON.parse(x.responseText); } catch (e) { return; }
      ['live', 'traffic', 'advice', 'hidden', 'last', 'state', 'notes', 'clients'].forEach(function(k){ S[k] = n[k]; });
      if (!open) draw(); else data();
    };
    x.send();
  }
  function rules(){
    return table('policies', [T.number, T.on_col, T.name, T.list, T.device, T.mode, T.limits, T.scope, T.actions], C.policies.map(function(p, i){
      var l = by('lists', p.list), d = p.device && by('devices', p.device), f = p.profile && by('profiles', p.profile), only = [];
      if (p.proto && p.proto !== 'any') only.push(p.proto.toUpperCase());
      if (p.family && p.family !== 'any') only.push('IPv' + p.family);
      return el('tr', { 'class': p.on ? '' : 'off', 'data-id': p.id }, [td(T.number, i + 1),
        td(T.on_col, el('input', { type: 'checkbox', checked: !!p.on, 'aria-label': T.on_col + ': ' + p.name, on: { change: function(){ p.on = this.checked; changed(); } } })),
        td(T.name, [p.name, live(p)]), td(T.list, l ? l.name : p.list), td(T.device, d ? d.name : T.everyone), td(T.mode, T[p.mode] + (f ? ': ' + f.name : '')), td(T.limits, only.join(', ') || '—'),
        td(T.scope, p.early ? (by("lists", p.list) || {}).dns ? T.in_either : T.in_router : T.in_engine),
        acts('policies', p, [button('↑', function(){ move(i, -1); }, null, { disabled: i === 0, 'aria-label': T.up + ': ' + p.name, title: T.up }),
          button('↓', function(){ move(i, 1); }, null, { disabled: i === C.policies.length - 1, 'aria-label': T.down + ': ' + p.name, title: T.down })])]);
    }), T.add_rule, T.rules_hint, C.lists.length ? '' : T.no_lists);
  }
  function lists(){
    return table('lists', [T.name, T.entries, T.used, T.actions], C.lists.map(function(l){
      var some = l.entries.slice(0, 5).map(short).join(', ') + (l.entries.length > 5 ? ', …' : '');
      return el('tr', { 'data-id': l.id }, [td(T.name, l.name), td(T.entries, [el('strong', {}, l.entries.length), ' ', el('span', { 'class': 'hint' }, some)]), td(T.used, users('lists', l.id).join(', ') || '—'), acts('lists', l)]);
    }), T.add_list, T.lists_hint);
  }
  function devices(){
    return table('devices', [T.name, T.macs, T.addresses, T.now, T.used, T.actions], C.devices.map(function(d){
      var now = [];
      arr(S.clients).forEach(function(c){ if (d.macs.indexOf(c.mac) >= 0) now = now.concat(arr(c.addresses)); });
      return el('tr', { 'data-id': d.id }, [td(T.name, d.name), td(T.macs, d.macs.join(' ') || '—'), td(T.addresses, d.addresses.join(' ') || '—'), td(T.now, now.join(' ') || '—'), td(T.used, users('devices', d.id).join(', ') || '—'), acts('devices', d)]);
    }), T.add_device, T.devices_hint);
  }
  function profiles(){
    var t = table('profiles', [T.name, T.protocols, T.args, T.used, T.actions], C.profiles.map(function(p){
      return el('tr', { 'data-id': p.id }, [td(T.name, p.name), td(T.protocols, [p.tcp && 'TCP', p.udp && 'UDP'].filter(Boolean).join(', ')), td(T.args, el('code', {}, p.args)), td(T.used, users('profiles', p.id).join(', ') || '—'), acts('profiles', p)]);
    }), T.add_profile, T.profiles_hint);
    if (!S.zapret) t.splice(2, 0, msg('warn', '', T.no_zapret));
    return t;
  }

  // ---- traffic
  var span = 'hour', facts = el('div', { id: 'rr-traffic' });
  function size(n){ var u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'], i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i && n < 100 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i]; }
  function plain(heads, rows, name){ return el('div', { 'class': 'tpm-tablewrap' }, el('table', { 'class': 'tpm-cards', 'data-kind': name }, [el('thead', {}, el('tr', {}, heads.map(function(h){ return el('th', {}, h); }))), el('tbody', {}, rows.map(function(r){ return el('tr', {}, r.map(function(v, i){ return td(heads[i], v); })); }))])); }
  function profileOf(args){ return C.profiles.filter(function(p){ return p.args === args; })[0]; }
  function data(){
    facts.textContent = '';
    var t = S.traffic, w = t && t[span], put = function(n){ if (n) facts.appendChild(n); };
    if (S.live && S.live.uncounted) put(msg('err', '', T.uncounted));
    if (!C.stats && !t) return;
    put(el('h3', {}, T.traffic)); put(el('div', { 'class': 'hint' }, T.traffic_hint));
    if (!w) { put(el('p', {}, T.waiting)); return; }
    if (t.off) put(msg('err', '', T.no_acct));
    if (t.lost) put(msg('warn', '', T.lost));
    if (t.blind !== undefined) put(msg('warn', '', T.blind.replace('%s', minutes(t.blind))));
    put(el('div', { 'class': 'inline-row' }, ['hour', 'day'].map(function(k){ return button(T[k], function(){ span = k; data(); }, span === k ? 'cbi-button-apply' : 'cbi-button-action', { 'aria-pressed': String(span === k), 'data-span': k }); })
      .concat([button(T.clear, function(){ send('clear', {}, reload); }, 'cbi-button-reset', { 'data-clear': '' }), w.whole ? null : el('span', { 'class': 'tpm-svc-hint' }, T.partial.replace('%s', minutes(t.seconds)))])));
    var ways = ['direct', 'zapret', 'proxy', 'engine_direct', 'block', 'outside', 'unknown'].filter(function(k){ return w.total[k].down + w.total[k].up + w.total[k].sessions > 0; });
    if (t.tunnel) ways.push('tunnel');
    put(plain([T.way, T.down_, T.up_, T.sessions], ways.map(function(k){ var v = w.total[k]; return [T['y_' + k], size(v.down), size(v.up), k === 'tunnel' ? '—' : v.sessions]; }), 'ways'));
    if (t.tunnel) put(el('div', { 'class': 'hint' }, T.tunnel_hint + (t.tunnel === 'port' ? ' ' + T.tunnel_port : '')));
    if (S.engine !== 'Xray') put(el('div', { 'class': 'hint' }, T.other_engine)); else if (!t.names) put(el('div', { 'class': 'hint' }, T.no_names));
    var who = {}; arr(S.clients).forEach(function(c){ arr(c.addresses).concat(c.lease || []).forEach(function(a){ if (c.name) who[a] = c.name; }); });
    var rows = arr(w.rows).map(function(x){ var p = by('policies', x.rule);
      return [x.name === '*' ? T.others : x.name || T.unknown_name, x.client === '*' ? '—' : who[x.client] || x.client, T['y_' + x.way], p ? p.name : x.rule || '—', size(x.down), size(x.up), x.sessions]; });
    if (rows.length) put(plain([T.resource, T.client, T.way, T.rule, T.down_, T.up_, T.sessions], rows, 'traffic'));
    if (w.more) put(el('div', { 'class': 'hint' }, T.more.replace('%s', w.more)));
    var some = arr(S.advice), hid = arr(S.hidden);
    if (some.length || hid.length) {
      put(el('h3', {}, T.advice)); put(el('div', { 'class': 'hint' }, T.advice_hint));
      if (some.length) put(plain([T.resource, T.y_proxy, T.sessions, T.actions], some.map(function(a){
        var p = a.proved && profileOf(a.proved);
        return [[a.name, p ? el('div', { 'class': 'hint' }, T.proved.replace('%s', function(){ return p.name; })) : null], size(a.bytes), a.sessions, el('div', { 'class': 'inline-row' }, [
          button(T.try_, function(){ variants.fill(a.name); }, null, { 'data-try': a.name }), button(T.create, function(){ edit('lists', null, { text: a.name }); }),
          button(T.hide, function(){ send('hide', { name: a.name }, function(r){ if (arr(r.errors).length) say(r); else fresh(); }); }, 'cbi-button-reset', { 'data-hide': a.name })])];
      }), 'advice'));
      if (hid.length) put(el('div', { 'class': 'hint' }, [T.hidden.replace('%s', '')].concat(hid.map(function(h){ return [h + ' ', el('a', { href: '#', role: 'button', on: { click: function(e){ e.preventDefault(); send('unhide', { name: h }, function(){ fresh(); }); } } }, T.unhide), ' ']; }).reduce(function(a, b){ return a.concat(b); }, []))));
    }
  }

  // ---- variants for a resource
  var variants = (function(){
    var url = text('', { placeholder: 'https://example.com/' }), code = text('200', { inputmode: 'numeric' }), marker = text(''), direct = option('checkbox', '', '1', false, T.direct_too), agree = option('checkbox', '', '1', false, T.agree);
    var out = el('div', { 'aria-live': 'polite', 'data-variants': '' }), waiting = null;
    function show(r){
      out.textContent = '';
      var p = r.profile && by('profiles', r.profile), words = (T['o_' + r.outcome] || T.o_unsure).replace('%s', function(){ return p ? p.name : r.profile; });
      if (r.why) words += ' ' + (T['r_' + r.why] || r.why) + '.';
      out.appendChild(msg(r.outcome === 'profile' || r.outcome === 'direct' ? 'trial' : 'warn', words));
      if (arr(r.log).length) out.appendChild(lines(r.log, function(l){ var q = by('profiles', l.way);
        return (q ? q.name : l.way === 'proxy' ? T.y_proxy : T.direct) + ': ' + (T['r_' + l.verdict] || l.verdict) + (l.code ? ' (' + l.code + ')' : '') + ', ' + l.ms + ' ' + T.ms; }));
    }
    function wait(id, tries){
      var x = new XMLHttpRequest();
      x.open('GET', D.url, true);
      x.onload = function(){
        var n; try { n = JSON.parse(x.responseText); } catch (e) { n = {}; }
        if (waiting !== id) return;
        if (n.last && n.last[id]) { waiting = null; show(n.last[id]); }
        else if (tries > 0) setTimeout(function(){ wait(id, tries - 1); }, 2000); else { waiting = null; show({ outcome: 'unsure' }); }
      };
      x.send();
    }
    function start(){
      if (waiting) return;
      send('test', { url: url.value.trim(), status: code.value, marker: marker.value, direct: direct.input.checked ? '1' : '', agreed: agree.input.checked ? '1' : '' }, function(r){
        out.textContent = '';
        if (arr(r.errors).length) { out.appendChild(msg('err', '', lines(r.errors))); return; }
        waiting = r.id;
        out.appendChild(el('p', {}, [T.running + ' ', button(T.stop, function(){ send('cancel', {}, function(){}); }, 'cbi-button-reset', { 'data-stop': '' })]));
        wait(r.id, 45);
      });
    }
    var box = el('div', { 'class': 'form', id: 'rr-variants' }, [row(T.check_url, url), row(T.check_status, code), row(T.check_marker, marker), direct.node, agree.node, button(T.start, start, null, { 'data-start': '' }), out]);
    box.addEventListener('keydown', function(e){ if (e.key === 'Enter' && e.target.type === 'text') { e.preventDefault(); start(); } });
    var node = el('details', {}, [el('summary', {}, el('strong', {}, T.variants)), el('div', { 'class': 'hint' }, T.variants_hint), box]);
    return { node: node, fill: function(name){ url.value = 'https://' + name + '/'; node.open = true; node.scrollIntoView({ block: 'nearest' }); marker.focus(); } };
  })();

  // ---- why this way
  var why = (function(){
    var client = text('', { list: 'rr-clients' }), address = text(''), host = text(''), proto = select('tcp', [['tcp', 'TCP'], ['udp', 'UDP']]), out = el('pre', { 'aria-live': 'polite', 'data-why': '', style: 'white-space:pre-wrap' });
    function ask(){ send('why', { source: client.value.trim(), address: address.value.trim(), name: host.value.trim(), proto: proto.value }, function(r){ out.textContent = arr(r.errors).length ? r.errors.join('\n') : r.text; }); }
    var box = el('div', { 'class': 'form', id: 'rr-why' }, [row(T.client, client), row(T.address, address), row(T.host, host), row(T.proto, proto), button(T.ask, ask, null, { 'data-ask': '' }), out,
      el('datalist', { id: 'rr-clients' }, arr(S.clients).filter(function(c){ return c.lease; }).map(function(c){ return el('option', { value: c.lease }, c.name); }))]);
    box.addEventListener('keydown', function(e){ if (e.key === 'Enter' && e.target.tagName === 'INPUT') { e.preventDefault(); ask(); } });
    return el('div', {}, [el('h3', {}, T.why), el('div', { 'class': 'hint' }, T.why_hint), box]);
  })();

  // ---- the page
  var head = el('div'), main = el('div'), answer = el('div', { 'aria-live': 'polite', id: 'rr-answer' }), foot = el('div', { 'class': 'bar' });
  function bar(){
    var d = dirty();
    foot.textContent = '';
    foot.appendChild(el('div', { 'class': 'inline-row' }, [
      button(T.check, function(){ send('check', {}, function(r){ say(r, T.checked); }); }, null, { disabled: busy, 'data-act': 'check' }),
      button(T.prepare, function(){ send('prepare', {}, function(r){ if (r.ready) { window.__xray_dirty = false; location.href = location.pathname + '?tab=resources'; } else say(r); }); }, 'cbi-button-apply', { disabled: busy, 'data-act': 'prepare' }),
      d ? button(T.discard, function(){ C = JSON.parse(saved); open = null; changed(); }, 'cbi-button-reset', { disabled: busy }) : null,
      el('span', { 'class': 'tpm-svc-hint' }, busy ? T.working : d ? T.changed : '')]));
  }
  function draw(){
    head.textContent = ''; main.textContent = '';
    head.appendChild(el('div', { 'class': 'svc-row' }, el('span', { 'class': 'svc-badge ' + { on: 'ok', off: '', broken: 'err' }[S.state], 'data-state': S.state }, T[S.state])));
    arr(S.notes).forEach(function(n){ head.appendChild(msg(n[0], '', n[1])); });
    head.appendChild(el('div', { 'class': 'hint' }, T.interfaces.replace('%s', arr(S.interfaces).join(', '))));
    var on = option('checkbox', '', '1', !!C.enabled, T.enabled);
    on.input.setAttribute('data-enabled', '');
    on.input.addEventListener('change', function(){ if (on.input.checked) C.enabled = true; else delete C.enabled; changed(); });
    head.appendChild(on.node);
    [['stats', T.stats_on, T.stats_hint], ['names', T.names_on, T.names_hint], ['probes', T.probes_on, T.probes_hint], ['comeback', T.comeback_on, T.comeback_hint]].forEach(function(k){
      if (k[0] === 'names' && (!C.stats || S.engine !== 'Xray') || k[0] === 'comeback' && !C.probes) return;
      var o = option('checkbox', '', '1', !!C[k[0]], k[1], k[2]);
      o.input.setAttribute('data-switch', k[0]);
      o.input.addEventListener('change', function(){ if (o.input.checked) C[k[0]] = true; else delete C[k[0]]; changed(); });
      head.appendChild(o.node);
    });
    rules().concat(lists(), devices(), profiles()).forEach(function(n){ main.appendChild(n); });
    data();
    bar();
  }
  C = clean(copy(S.config)); saved = JSON.stringify(C);
  [head, main, facts, variants.node, why, answer, foot].forEach(function(n){ root.appendChild(n); });
  try {
    var draft = JSON.parse(sessionStorage.getItem(KEY) || 'null');
    if (draft && draft.rev === S.rev && JSON.stringify(clean(draft.config)) !== saved) { C = clean(draft.config); answer.appendChild(msg('trial', '', T.kept)); }
    else sessionStorage.removeItem(KEY);
  } catch (e) {}
  keep(); draw();
  // From the journal: a name or an address for one of the lists.
  if (D.add && /^[\w.:\/-]{1,253}$/.test(D.add)) {
    var to = select('', [['', T.add_new]].concat(C.lists.map(function(l){ return [l.id, l.name]; })));
    var box = msg('trial', '', [T.add_to.replace('%s', function(){ return D.add; }) + ' ', to, ' ', button(T.pick, function(){
      var l = to.value && by('lists', to.value);
      box.remove();
      if (!l) { edit('lists', null, { text: D.add }); return; }
      send('import', { text: D.add }, function(r){
        if (arr(r.errors).length || !arr(r.entries).length) { say({ errors: arr(r.errors).length ? r.errors : arr(r.bad).map(function(b){ return b[1] + ' — ' + b[2]; }) }); return; }
        if (l.entries.indexOf(r.entries[0]) < 0) l.entries = l.entries.concat(r.entries).sort();
        changed();
      });
    }, null, { 'data-add-to': '' })]);
    root.insertBefore(box, main);
  }
})();
</script>]=] })
  end
end

return M
