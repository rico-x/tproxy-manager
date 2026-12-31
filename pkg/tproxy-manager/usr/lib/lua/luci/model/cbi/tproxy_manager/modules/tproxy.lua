local cbi = require "luci.cbi"
local backup = require "tproxy_manager.backup"
local SimpleSection, DummyValue, Button = cbi.SimpleSection, cbi.DummyValue, cbi.Button

local BACKUP_MODULE_LABELS = {
  core = "TPROXY", xray = "Xray", mihomo = "Mihomo", singbox = "sing-box",
  watchdog = "Watchdog", geo = "GEO",
}

local function backup_diff_line_class(tag)
  if tag == "add" then return "bkdiff-add" end
  if tag == "del" then return "bkdiff-del" end
  return "bkdiff-same"
end

local function render(ctx)
  local m, uci, http, sys, fs, disp = ctx.m, ctx.uci, ctx.http, ctx.sys, ctx.fs, ctx.disp
  local pcdata, fval, fval_last, pick_form_or_uci = ctx.pcdata, ctx.fval, ctx.fval_last, ctx.pick_form_or_uci
  local self_url, redirect_here = ctx.self_url, ctx.redirect_here
  local service_block, set_err, get_err, set_info, get_info = ctx.service_block, ctx.set_err, ctx.get_err, ctx.set_info, ctx.get_info
  local write_file, read_file, is_port, append_line_unique = ctx.write_file, ctx.read_file, ctx.is_port, ctx.append_line_unique
  local trim, is_ipv4, is_uint, is_abs_path = ctx.trim, ctx.is_ipv4, ctx.is_uint, ctx.is_abs_path
  local is_iface_name, is_nft_table_name, is_fwmark = ctx.is_iface_name, ctx.is_nft_table_name, ctx.is_fwmark
  local netm_init = ctx.netm_init
  local utils = ctx.utils
  local safe_apply = require "tproxy_manager.safe_apply"
  local safe_view = require "tproxy_manager.safe_apply_view"
  local engines = ctx.engines
  local proxy_engine = ctx.proxy_engine or "xray"
  local _ = ctx._ or function(s) return s end
  local PKG = ctx.PKG
  local defaults = {
    ifaces = "br-lan",
    ipv6_enabled = "1",
    tproxy_port = "61219",
    port_mode = "bypass",
    src_mode = "off",
    nft_table = "tp_mgr",
    fwmark_tcp = "0x1",
    fwmark_udp = "0x2",
    rttab_tcp = "100",
    rttab_udp = "101",
    log_enabled = "1",
    ports_file = ctx.BASE_DIR .. "/tproxy-manager.ports",
    bypass_v4_file = ctx.BASE_DIR .. "/tproxy-manager.v4",
    bypass_v6_file = ctx.BASE_DIR .. "/tproxy-manager.v6",
    src_only_v4_file = ctx.BASE_DIR .. "/tproxy-manager.src4.only",
    src_only_v6_file = ctx.BASE_DIR .. "/tproxy-manager.src6.only",
    src_bypass_v4_file = ctx.BASE_DIR .. "/tproxy-manager.src4.bypass",
    src_bypass_v6_file = ctx.BASE_DIR .. "/tproxy-manager.src6.bypass",
  }
  local read_option = utils.main_reader(uci, PKG)
  local function getu(k)
    local v = read_option(k)
    if v == nil or v == "" then return defaults[k] or "" end
    if type(v) ~= "string" and type(v) ~= "number" then return defaults[k] or "" end
    return tostring(v)
  end

  -- After a refused save or before a trial the page is drawn from the request, so that
  -- nothing typed is lost. Otherwise it shows what is saved.
  local posted = http.getenv("REQUEST_METHOD") == "POST" and http.formvalue("tpx_rev") ~= nil
  local function getf(k)
    local v = posted and http.formvalue("tpx_" .. k) or nil
    if type(v) == "string" then return v end
    return getu(k)
  end
  local function flag(k)
    if posted then return http.formvalue("tpx_" .. k) ~= nil end
    return getu(k) == "1"
  end

  -- Toolbar handlers for log
  if http.formvalue("_refreshlog_tproxy") then
    set_err(nil); redirect_here("tproxy"); return m
  end
  if http.formvalue("_clearlog_tproxy") then
    -- Restarting `log` is what actually drops the ring buffer. Clearing
    -- the banner regardless read as success even when it failed.
    if sys.call("/etc/init.d/log restart >/dev/null 2>&1") == 0 then
      set_err(nil)
    else
      set_info(nil); set_err(_("Failed to clear the log."))
    end
    redirect_here("tproxy"); return m
  end
  -- engine_message: engines.lua reports a stable code plus parameters instead
  -- of an English sentence. It is outside the LuCI i18n domain, and a sentence
  -- assembled there by concatenation could never be found in the catalog — so
  -- every engine message is built here, where _() actually applies.
  local function engine_problem(p)
    if p.code == "restore_failed" then
      return _("the previous configuration could NOT be restored")
    elseif p.code == "restore_permissions" then
      return _("the restored configuration file permissions could not be secured")
    elseif p.code == "target_not_stopped" then
      return string.format(_("%s could not be stopped"), p.engine)
    elseif p.code == "resources_not_restored" then
      return _("the files of resource routing could not be put back: apply its rules again")
    elseif p.code == "previous_not_up" then
      return string.format(_("%s did not come back up"), p.engine)
    elseif p.code == "stack_not_restarted" then
      return string.format(_("could not restart %s"), p.services)
    elseif p.code == "autostart_not_restored" then
      return string.format(_("autostart could not be restored for %s: the next reboot may start the wrong engine"), p.services)
    end
    return p.code
  end

  local function engine_message(code, p)
    p = p or {}
    if code == "not_installed" then
      return string.format(_("Binary is not installed: %s"), p.binary or "")
    elseif code == "resources" then
      return string.format(_("The engine was not changed, the applied rules need it: %s"), p.why or "")
    elseif code == "stage_failed" then
      return _("Failed to stage the engine switch - nothing was changed.")
    elseif code == "commit_failed" then
      return _("Failed to save the engine selection - no services were restarted.") .. (p.why and " " .. p.why or "")
    elseif code == "did_not_start_reverted" then
      local msg = string.format(_("%s did not start; reverted to %s."), p.target or "", p.previous or "")
      -- The init script's own verdict, when it has one. "Did not start" on its own
      -- sends the user to look at the engine, while the answer is usually the init
      -- script they pointed us to: absent, or shipped disabled in its own config.
      if p.reason == "no_init_script" then
        msg = msg .. " " .. string.format(_("There is no executable init script at %s."), p.service_path or "")
      elseif p.reason == "no_instances" then
        msg = msg .. " " .. string.format(
          _("%s ran but started nothing: that service is disabled in its own configuration. Point the engine at the init script shipped with this package, or enable the service."),
          p.service_path or "")
      elseif p.reason == "start_failed" then
        msg = msg .. " " .. string.format(_("The start command %s returned an error."), p.service_path or "")
      end
      return msg
    elseif code == "rollback_incomplete" then
      local parts = {}
      for _idx, problem in ipairs(p.problems or {}) do parts[#parts + 1] = engine_problem(problem) end
      local msg = string.format(_("%s did not start; ROLLBACK INCOMPLETE: %s. Check the engine and service status manually."),
        p.target or "", table.concat(parts, "; "))
      if p.stuck then
        msg = msg .. " " .. string.format(_("Still running and holding the TPROXY port: %s."), p.stuck)
      end
      return msg
    elseif code == "no_version_manager" then
      return string.format(_("No version manager configured for %s."), p.engine or "")
    elseif code == "latest_unavailable" then
      if p.out and p.out ~= "" then return p.out end
      return string.format(_("Latest %s version is not available."), p.engine or "")
    elseif code == "install_failed" then
      if p.out and p.out ~= "" then return p.out end
      return string.format(_("%s install failed."), p.engine or "")
    end
    return code
  end

  if http.formvalue("_install_engine") and engines then
    local target = engines.normalize(http.formvalue("_install_engine"))
    local ok, code, params = engines.install_latest(target)
    if ok then
      set_err(nil)
      -- The version script's own output is shown when it produced any;
      -- otherwise a plain confirmation. Passing this through engine_message()
      -- would compose "Xray installed: Xray installed."
      local out = params and params.out or ""
      if code == "background" then
        set_info(out)
      elseif out ~= "" then
        set_info(string.format(_("%s installed: %s"), engines.def(target).label, out))
      else
        set_info(string.format(_("%s installed."), engines.def(target).label))
      end
    else
      set_info(nil)
      set_err(engine_message(code, params))
    end
    redirect_here("tproxy")
    return m
  end
  -- Exactly one engine may start at boot. Offered as a button rather than done
  -- silently on page load: it changes service state, which is the user's call.
  if http.formvalue("_fix_engine_autostart") == "1" and engines then
    local failed = engines.align_autostart(uci, PKG, proxy_engine)
    if failed == "" then
      set_err(nil)
      set_info(string.format(_("Autostart left on for %s only."), engines.def(proxy_engine).label))
    else
      set_info(nil)
      set_err(string.format(_("Could not change autostart for: %s"), failed))
    end
    redirect_here("tproxy"); return m
  end

  -- Put the live check command back in step with the active engine. A button and
  -- not an automatic repair: the stored value may be a deliberate customisation
  -- of the OTHER engine that a switch is about to restore.
  if http.formvalue("_fix_test_command") == "1" and engines then
    local want = engines.profile_value(uci, PKG, proxy_engine, "test_command")
    if want == "" then
      set_info(nil)
      set_err(_("The active engine has no check command of its own."))
    elseif utils.uci_stage(uci, PKG, "main", "watchdog_test_command", want) and uci:commit(PKG) then
      set_err(nil)
      set_info(string.format(_("Check command set to %s."), want))
    else
      set_info(nil)
      set_err(_("Could not save the check command."))
    end
    redirect_here("tproxy"); return m
  end

  -- Per-engine init script paths. Written to the engine's own profile, and to
  -- the live key as well when that engine is the active one, so the UI and the
  -- watchdog immediately agree with what was entered.
  if http.formvalue("_save_engine_paths") == "1" and engines then
    local changed, failed, invalid = 0, false, nil
    for __, id in ipairs(engines.ORDER) do
      local value = trim(http.formvalue("engine_service_path_" .. id) or "")
      if value ~= "" then
        if not utils.is_abs_path(value) then
          invalid = engines.def(id).label
          break
        end
        local current = engines.profile_value(uci, PKG, id, "service_path")
        if value ~= current then
          if not utils.uci_stage(uci, PKG, "main", id .. "_profile_service_path", value) then failed = true end
          if id == proxy_engine then
            if not utils.uci_stage(uci, PKG, "main", "watchdog_service_path", value) then failed = true end
          end
          changed = changed + 1
        end
      end
    end
    if invalid then
      uci:revert(PKG)
      set_info(nil)
      set_err(string.format(_("Invalid absolute path for %s."), invalid))
    elseif failed then
      uci:revert(PKG)
      set_info(nil)
      set_err(_("Failed to save settings."))
    elseif changed == 0 then
      set_err(nil)
      set_info(_("Nothing to save: the paths are unchanged."))
    else
      local ok_commit, why = utils.commit_uci(uci, PKG)
      if ok_commit then
        set_err(nil); set_info(_("Init script paths saved."))
      elseif why == "permissions" then
        set_info(nil); set_err(_("Settings saved, but the configuration file permissions could not be secured."))
      else
        set_info(nil); set_err(_("Failed to save settings."))
      end
    end
    redirect_here("tproxy"); return m
  end

  if http.formvalue("_activate_proxy_engine") == "1" and engines then
    local target = engines.normalize(http.formvalue("proxy_engine_choice") or proxy_engine)
    local ok, msg, warn, detail = engines.activate(uci, PKG, target)
    if not ok then
      -- On failure the second value is a code and the third its parameters.
      set_info(nil)
      set_err(engine_message(msg, warn))
      redirect_here("tproxy")
      return m
    end
    -- The engine is running, but the switch may still be partial. Every
    -- warning is surfaced: reporting plain success while TPROXY still
    -- points at the previous engine's port is what this reports on.
    local notes = {}
    if warn and warn:find("permissions", 1, true) then
      notes[#notes + 1] = _("Settings saved, but the configuration file permissions could not be secured.")
    end
    if warn and warn:find("services", 1, true) then
      notes[#notes + 1] = string.format(
        _("The engine is running, but these services did not restart: %s. Traffic may still be routed to the previous engine."),
        detail or "")
    end
    if #notes > 0 then
      set_info(nil)
      set_err(string.format(_("Proxy engine activated: %s"), msg or target) .. "\n" ..
        table.concat(notes, "\n"))
    else
      set_err(nil)
      set_info(string.format(_("Proxy engine activated: %s"), msg or target))
    end
    http.redirect(self_url({ tab = engines.def(target).tab }))
    return m
  end

  -- TPROXY service
  do
    local ss = m:section(SimpleSection, _("TPROXY service status and controls"))
    service_block(ss, "tproxy-manager", "TPROXY", "tproxy")
  end

  -- Active proxy engine selector.
  if engines then
    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_active_proxy_engine")
    dv.rawhtml = true
    function dv.cfgvalue()
      local rows = {}
      rows[#rows + 1] = "<div class='box editor-wrap'>"
      rows[#rows + 1] = "<div class='inline-row' style='gap:.5rem;flex-wrap:wrap'>"
      rows[#rows + 1] = "<strong>" .. pcdata(_("Active proxy engine")) .. "</strong>"
      rows[#rows + 1] = "<select name='proxy_engine_choice'>"
      for __, id in ipairs(engines.ORDER) do
        local def = engines.def(id)
        local sel = (id == proxy_engine) and " selected" or ""
        rows[#rows + 1] = string.format("<option value='%s'%s>%s</option>", pcdata(id), sel, pcdata(def.label))
      end
      rows[#rows + 1] = "</select>"
      rows[#rows + 1] = "<button class='cbi-button cbi-button-apply' name='_activate_proxy_engine' value='1'>" .. pcdata(_("Activate")) .. "</button>"
      rows[#rows + 1] = "</div>"
      rows[#rows + 1] = "<div style='display:grid;grid-template-columns:minmax(6rem,11rem) minmax(0,1fr);gap:.25rem .7rem;margin-top:.55rem'>"
      local statuses = {}
      for __, id in ipairs(engines.ORDER) do
        local st = engines.status(uci, PKG, id)
        statuses[id] = st
        local def = engines.def(id)
        local active = (id == proxy_engine)
        local badge = active and (" <span class='svc-badge ok'>" .. pcdata(_("active engine")) .. "</span>") or ""
        local installed = st.installed and _("installed") or _("not installed")
        local running = st.running and _("running") or _("stopped")
        local enabled = st.enabled and _("enabled") or _("disabled")
        local installed_cls = st.installed and "ok" or "err"
        local running_cls = st.running and "ok" or "err"
        local enabled_cls = st.enabled and "ok" or "err"
        local install_btn = ""
        if not st.installed then
          install_btn = string.format(
            " <button class='cbi-button cbi-button-apply small-btn' name='_install_engine' value='%s'" ..
            " onclick=\"return (window.__xray_guard?window.__xray_guard():true) && confirm('%s')\">%s</button>",
            pcdata(id),
            pcdata(string.format(_("Install the latest %s now?"), def.label)),
            pcdata(_("Install"))
          )
        end
        -- The init script path stays a single line of text; the input appears only
        -- when the pencil next to it is clicked. Someone running a differently
        -- packaged daemon can point the engine at their own script without the
        -- three editors taking up the block permanently.
        rows[#rows + 1] = string.format(
          "<div><strong>%s</strong>%s%s</div>" ..
          "<div class='tpm-engine-row'>" ..
          "<span class='svc-badge %s'>%s</span> · <span class='svc-badge %s'>%s</span> · <span class='svc-badge %s'>%s</span> · " ..
          "<code class='tpm-svc-view'>%s</code>" ..
          "<button type='button' class='tpm-svc-edit' title='%s' aria-label='%s'>%s</button>" ..
          "<input class='tpm-svc-path' id='engine_svc_%s' type='text' name='engine_service_path_%s' value='%s' spellcheck='false' aria-label='%s'>" ..
          "</div>",
          pcdata(def.label), badge, install_btn,
          installed_cls, pcdata(installed),
          running_cls, pcdata(running),
          enabled_cls, pcdata(enabled),
          pcdata(st.service_path or ""),
          pcdata(_("Edit the init script path")), pcdata(_("Edit the init script path")), "&#9998;",
          pcdata(id), pcdata(id), pcdata(st.service_path or ""), pcdata(_("init script"))
        )
      end
      rows[#rows + 1] = "</div>"
      rows[#rows + 1] = "<div class='tpm-svc-actions'>" ..
        "<button class='cbi-button cbi-button-apply small-btn' name='_save_engine_paths' value='1'>" ..
        pcdata(_("Save init script paths")) .. "</button>" ..
        "<span class='tpm-svc-hint'>" ..
        pcdata(_("Absolute path to the init script that starts this engine.")) .. "</span></div>"
      rows[#rows + 1] = [==[
<script>
(function(){
  var box = document.currentScript && document.currentScript.parentElement;
  if (!box) return;
  box.addEventListener('click', function(e){
    var btn = e.target.closest && e.target.closest('.tpm-svc-edit');
    if (!btn) return;
    var row = btn.closest('.tpm-engine-row');
    if (!row) return;
    row.classList.add('editing');
    box.classList.add('editing-any');
    var input = row.querySelector('.tpm-svc-path');
    if (input) { input.focus(); input.select(); }
  });
})();
</script>]==]
      -- Two engines in autostart means a race for the TPROXY port on the next
      -- boot, and whichever wins silently decides how traffic is routed.
      local autostart_on = engines.autostart_conflicts and engines.autostart_conflicts(uci, PKG) or {}
      if #autostart_on > 1 then
        local names = {}
        for __, item in ipairs(autostart_on) do names[#names + 1] = item.label end
        rows[#rows + 1] = string.format(
          "<div class='msg err' style='margin-top:.5rem'>%s<div class='inline-row' style='margin-top:.35rem'>" ..
          "<button class='cbi-button cbi-button-apply small-btn' name='_fix_engine_autostart' value='1'>%s</button></div></div>",
          pcdata(string.format(
            _("Autostart is on for more than one engine (%s): after a reboot they compete for the TPROXY port."),
            table.concat(names, ", "))),
          pcdata(string.format(_("Leave autostart on for %s only"), engines.def(proxy_engine).label))
        )
      end
      -- The watchdog's live test command can fall out of step with the active
      -- engine: an install that never switched, a restored backup, a hand edit.
      -- The probe now prefers the engine's own profile, so links keep being
      -- measured correctly -- but the stored value is still wrong and the next
      -- reader of it may not be as forgiving, so it is reported rather than
      -- silently repaired.
      do
        local want = engines.profile_value(uci, PKG, proxy_engine, "test_command")
        local live = trim(uci:get(PKG, "main", "watchdog_test_command") or "")
        if want ~= "" and live ~= "" and live ~= want then
          rows[#rows + 1] = string.format(
            "<div class='msg err' style='margin-top:.5rem'>%s<div class='inline-row' style='margin-top:.35rem'>" ..
            "<button class='cbi-button cbi-button-apply small-btn' name='_fix_test_command' value='1'>%s</button></div></div>",
            pcdata(string.format(
              _("The watchdog check command (%s) does not belong to the active engine %s. Links are being checked with %s."),
              live, engines.def(proxy_engine).label, want)),
            pcdata(_("Use the active engine's command"))
          )
        end
      end
      local active_status = statuses[proxy_engine] or engines.status(uci, PKG, proxy_engine)
      if not active_status.installed then
        rows[#rows + 1] = "<div style='margin-top:.55rem;color:var(--tpm-warn)'>" .. pcdata(_("Selected proxy engine binary is not installed.")) .. "</div>"
      end
      rows[#rows + 1] = "</div>"
      return table.concat(rows)
    end
  end

  -- Builds the running rules once more from the settings they were built from.
  do
    local top = m:section(SimpleSection, ""); top.anonymous = true
    local dv = top:option(DummyValue, "_pretitle_restart"); dv.rawhtml = true
    function dv.cfgvalue()
      local note = ""
      local un = safe_apply.unapplied(getu)
      if un and #un > 0 then
        note = "<div class='msg trial' style='border-color:var(--tpm-warn)'><strong>" .. pcdata(_("Saved, not applied")) .. "</strong>: " ..
          pcdata(safe_view.unapplied_text(un, _)) .. "\n" ..
          pcdata(_("The running rules still use the previous values. Press \"Apply with confirmation\" to try the saved ones.")) .. "</div>"
      end
      return string.format([[%s
<div class="inline-row" style="margin:.25rem 0 .25rem 0">
  <button class="cbi-button cbi-button-reload" name="_tproxy_restart" value="1" title="%s">%s</button>
</div>]], note,
        pcdata(_("Build the running rules again. Settings that are not applied stay not applied.")),
        pcdata(_("Restart"))
      )
    end
  end

  -- System log below the restart button.
  do
    local sl  = m:section(SimpleSection)
    local log = sl:option(DummyValue, "_log_tproxy"); log.rawhtml = true
    function log.cfgvalue()
      return ctx.log_block("tproxy", "_refreshlog_tproxy", "_clearlog_tproxy")
    end
    -- Hidden POST buttons.
    local rfr = sl:option(Button, "_refreshlog_tproxy"); rfr.title = ""; rfr.inputtitle = "Refresh"
    rfr.inputstyle = "action"; function rfr.render() end
    function rfr.write(self, section) if not self.map:formvalue(self:cbid(section)) then return end; redirect_here("tproxy") end
    local clr = sl:option(Button, "_clearlog_tproxy"); clr.title = ""; clr.inputtitle = "Clear log"
    clr.inputstyle = "remove"; function clr.render() end
    function clr.write(self, section)
      if not self.map:formvalue(self:cbid(section)) then return end
      if sys.call("/etc/init.d/log restart >/dev/null 2>&1") == 0 then
        set_err(nil)
      else
        set_info(nil); set_err(_("Failed to clear the log."))
      end
      redirect_here("tproxy")
    end
  end

  local main_s = m:section(SimpleSection, _("TPROXY main settings"))

  -- Interfaces (left col)
  do
    local dv = main_s:option(DummyValue, "_ifaces"); dv.rawhtml = true
    function dv.cfgvalue()
      local current = getu("ifaces"):gsub(","," "):gsub("%s+"," ")
      local set, missing = {}, {}
      for w in current:gmatch("(%S+)") do
        if utils.is_iface_name(w) and not fs.stat("/sys/class/net/" .. w) then missing[#missing + 1] = w end
        set[w] = true
      end
      if posted then
        setmetatable(set, { __index = function(__, d) return http.formvalue("tpx_if_" .. d) ~= nil end })
        for w in current:gmatch("(%S+)") do set[w] = http.formvalue("tpx_if_" .. w) ~= nil end
      end

      local exclude = {}
      uci:foreach("firewall", "zone", function(s)
        if (s.name == "wwan") then
          local secname = s[".name"]
          local nets = uci:get_list("firewall", secname, "network") or {}
          local devs = uci:get_list("firewall", secname, "device") or {}
          for __, d in ipairs(devs) do exclude[d] = true end
          local nm = netm_init()
          if nm then
            for __, n in ipairs(nets) do
              local iface = nm:get_interface(n)
              if iface then
                if iface.get_device then
                  local d = iface:get_device()
                  if d and d.name then exclude[d:name()] = true end
                end
                if iface.get_devices then
                  local ds = iface:get_devices()
                  if ds then
                    for __, dv in ipairs(ds) do
                      if dv and dv.name then exclude[dv:name()] = true end
                    end
                  end
                end
                if iface.ifname then
                  local ifn = iface:ifname()
                  if ifn then exclude[ifn] = true end
                end
              end
            end
          end
        end
      end)

      local buf = {}
      buf[#buf+1] = string.format(
        "<style>#cbi-tproxy_manager [id$='_ifaces']{display:flex;flex-wrap:wrap;gap:var(--tpm-2);margin-bottom:var(--tpm-2)}</style>"
          .. "<div class='box'><div style='margin-bottom:.4rem'><strong>%s</strong></div>",
        pcdata(_("Interfaces"))
      )

      for __,d in ipairs((sys.net and sys.net.devices and sys.net.devices()) or {}) do
        if d ~= "lo" and not d:match("^wwan") and not exclude[d] then
          local chk = set[d] and "checked" or ""
          buf[#buf+1] = string.format(
            '<label style="display:inline-block;margin-right:.5rem"><input type="checkbox" name="tpx_if_%s" value="1" %s/> %s</label>',
            pcdata(d), chk, pcdata(d)
          )
        end
      end
      -- Configured but not there now: a VPN that is down. A save must not drop it.
      for __, d in ipairs(missing) do
        buf[#buf+1] = string.format(
          '<label style="display:inline-block;margin-right:.5rem"><input type="checkbox" name="tpx_if_%s" value="1" %s/> %s <span class="svc-badge warn">(%s)</span></label>',
          pcdata(d), set[d] and "checked" or "", pcdata(d), pcdata(_("no such interface now")))
      end
      buf[#buf+1] = string.format(
        "<div style='margin-top:.4rem'><label><input type='checkbox' name='tpx_ipv6_enabled' value='1' %s/> IPv6</label></div>",
        flag("ipv6_enabled") and "checked" or "")
      buf[#buf+1] = "</div>"
      local out = {}
      out[#out+1] = "<div class='tpx-two'><div class='col'>"
      out[#out+1] = table.concat(buf)
      out[#out+1] = "</div>"
      return table.concat(out)
    end
  end

  -- Ports (right col)
  do
    local dv = main_s:option(DummyValue, "_ports"); dv.rawhtml = true
    function dv.cfgvalue()
      local u_p_all = getu("tproxy_port")
      local u_p_tcp = getu("tproxy_port_tcp")
      local u_p_udp = getu("tproxy_port_udp")
      local f_p_all = http.formvalue("tpx_port") or ""
      local f_p_tcp = http.formvalue("tpx_port_tcp") or ""
      local f_p_udp = http.formvalue("tpx_port_udp") or ""
      local f_split = http.formvalue("tpx_split") ~= nil
      if posted and not f_split then u_p_tcp, u_p_udp = "", "" end

      local p_all = (f_p_all ~= "" and f_p_all) or u_p_all
      local p_tcp = (f_p_tcp ~= "" and f_p_tcp) or u_p_tcp
      local p_udp = (f_p_udp ~= "" and f_p_udp) or u_p_udp

      local uci_split = (u_p_tcp ~= "" or u_p_udp ~= "") and not (u_p_tcp == u_p_all and u_p_udp == u_p_all)
      local split_on = f_split or uci_split

      local eff_tcp = (p_tcp ~= "" and p_tcp or p_all)
      local eff_udp = (p_udp ~= "" and p_udp or p_all)

      local right = ([[<div class="box">
        <div class="inline-row"><label><input type="checkbox" id="tpx_split" name="tpx_split" value="1" %s/> %s</label></div>
        <div id="p_all_row" style="margin-top:.25rem"><label>%s:</label>
          <input type="number" id="tpx_port" name="tpx_port" value="%s" min="1" max="65535" step="1" style="width:120px">
        </div>
        <div id="p_tcp_row" style="display:none;margin-top:.25rem"><label>%s:</label>
          <input type="number" id="tpx_port_tcp" name="tpx_port_tcp" value="%s" min="1" max="65535" step="1" style="width:120px">
        </div>
        <div id="p_udp_row" style="display:none;margin-top:.25rem"><label>%s:</label>
          <input type="number" id="tpx_port_udp" name="tpx_port_udp" value="%s" min="1" max="65535" step="1" style="width:120px">
        </div>
        <script>
          (function(){
            var form = document.querySelector('form'); if(form){ form.setAttribute('novalidate','novalidate'); }
            var split=document.getElementById('tpx_split');
            var allr=document.getElementById('p_all_row'), t=document.getElementById('p_tcp_row'), u=document.getElementById('p_udp_row');
            var ipAll=document.getElementById('tpx_port'), ipT=document.getElementById('tpx_port_tcp'), ipU=document.getElementById('tpx_port_udp');
            function upd(){
              var on = split && split.checked;
              allr.style.display = on ? 'none' : 'block';
              t.style.display = on ? 'block' : 'none';
              u.style.display = on ? 'block' : 'none';
              if(on){
                ipAll.disabled = true; ipAll.required = false;
                ipT.disabled = false;  ipU.disabled = false;
                ipT.required = true;   ipU.required = true;
              }else{
                ipAll.disabled = false; ipAll.required = true;
                ipT.disabled = true;    ipU.disabled = true;
                ipT.required = false;   ipU.required = false;
                ipT.value=''; ipU.value='';
              }
            }
            if(split){ split.addEventListener('change',function(){
              if (window.__xray_dirty && !confirm('%s')) { split.checked = !split.checked; return; }
              upd();
            }); }
            upd();
          })();
        </script>
      </div>]]):format(
        split_on and "checked" or "",
        pcdata(_("Split TCP/UDP")),
        pcdata(_("Port")),
        pcdata(p_all),
        pcdata(_("TCP port")),
        pcdata(eff_tcp),
        pcdata(_("UDP port")),
        pcdata(eff_udp),
        pcdata(_("There are unsaved changes. Leave without saving?"))
      )
      return "<div class='col'>" .. right .. "</div></div>"
    end
  end

  -- Modes
  do
    local dv = main_s:option(DummyValue, "_modes"); dv.rawhtml = true
    function dv.cfgvalue()
      local pm = pick_form_or_uci(fval("tpx_port_mode"), getu("port_mode"))
      local sm = pick_form_or_uci(fval("tpx_src_mode"),  getu("src_mode"))
      local function opt(val, cur, title)
        return string.format('<option value="%s"%s>%s</option>', val, (val==cur) and " selected" or "", title)
      end
      return ([[<div class="box">
        <div class="inline-row"><label>%s:</label>
          <select name="tpx_port_mode">%s%s</select>
        </div>
        <div class="inline-row" style="margin-top:.25rem"><label>%s:</label>
          <select id="tpx_src_mode" name="tpx_src_mode">%s%s%s</select>
        </div>
        <script>
        (function(){
          function qs(s){ return document.querySelector(s) }
          function buildUrl(){
            var base = ']].. pcdata(disp.build_url("admin","network","tproxy_manager").."?tab=tproxy") ..[[';
            var pm = (qs('select[name="tpx_port_mode"]')||{}).value || '';
            var sm = (qs('#tpx_src_mode')||{}).value || '';
            var lf = (qs('#unified-editor select[name="list_file"]')||{}).value || '';
            var jf = (qs('#json-editor select[name="json_file"]')||{}).value || '';
            var cf = (qs('#clash-editor select[name="clash_file"]')||{}).value || '';
            var url = base + '&tpx_port_mode=' + encodeURIComponent(pm) + '&tpx_src_mode=' + encodeURIComponent(sm);
            if (lf) url += '&list_file=' + encodeURIComponent(lf);
            if (jf) url += '&json_file=' + encodeURIComponent(jf);
            if (cf) url += '&clash_file=' + encodeURIComponent(cf);
            return url;
          }
          var pmSelect = qs('select[name="tpx_port_mode"]');
          var smSelect = qs('#tpx_src_mode');
          function go(){ if (!window.__xray_guard || window.__xray_guard()) location.href = buildUrl(); }
          if (pmSelect) pmSelect.addEventListener('change', go);
          if (smSelect) pmSelect && smSelect.addEventListener('change', go);
        })();
        </script>
      </div>]]):format(
        pcdata(_("Port mode")),
        opt("bypass",pm,"bypass"),
        opt("only",pm,"only"),
        pcdata(_("Source mode")),
        opt("off",sm,"off"),
        opt("only",sm,"only"),
        opt("bypass",sm,"bypass")
      )
    end
  end

  -- Unified editor and DHCP picker.
  do
    local se = m:section(SimpleSection, "")
    local dv = se:option(DummyValue, "_uniedit"); dv.rawhtml = true
    function dv.cfgvalue()
      local pmode_form = fval("tpx_port_mode")
      local smode      = pick_form_or_uci(fval("tpx_src_mode"),  getu("src_mode"))
      local pmode      = pick_form_or_uci(pmode_form, getu("port_mode"))

      local ports = getu("ports_file")
      local bv4   = getu("bypass_v4_file")
      local bv6   = getu("bypass_v6_file")
      local so4   = getu("src_only_v4_file")
      local so6   = getu("src_only_v6_file")
      local sb4   = getu("src_bypass_v4_file")
      local sb6   = getu("src_bypass_v6_file")

      local options = {}
      if ports ~= "" then options[#options+1] = {ports, _("Ports").." ("..((pmode and pmode~="") and pmode or "?")..")", "none"} end
      if bv4   ~= "" then options[#options+1] = {bv4,   "bypass IPv4", "none"} end
      if bv6   ~= "" then options[#options+1] = {bv6,   "bypass IPv6", "none"} end
      if so4   ~= "" then options[#options+1] = {so4,   "src only IPv4", "only"} end
      if so6   ~= "" then options[#options+1] = {so6,   "src only IPv6", "only"} end
      if sb4   ~= "" then options[#options+1] = {sb4,   "src bypass IPv4", "bypass"} end
      if sb6   ~= "" then options[#options+1] = {sb6,   "src bypass IPv6", "bypass"} end

      if #options == 0 then
        return "<div class='box editor-wrap' style='color:var(--tpm-muted)'>" .. _("No list file paths are configured in UCI. Set paths in Additional settings.") .. "</div>"
      end

      local chosen = fval("list_file")
      local found=false; for __,o in ipairs(options) do if o[1]==chosen then found=true end end
      if not found then chosen = options[1][1] end

      local function visible_for_mode(kind, sm)
        if kind=="none" then return true end
        if sm=="only"  and kind=="only"  then return true end
        if sm=="bypass" and kind=="bypass" then return true end
        return false
      end
      local chosen_kind = "none"
      for __,o in ipairs(options) do if o[1]==chosen then chosen_kind=o[3] end end
      if not visible_for_mode(chosen_kind, smode) then
        for __,o in ipairs(options) do if visible_for_mode(o[3], smode) then chosen = o[1]; break end end
      end

      local content = read_file(chosen)
      if posted and fval("list_file") == chosen then
        content = tostring(http.formvalue("uniedit_text") or content):gsub("\r\n", "\n")
      end

      local desc = ""
      if chosen == ports then
        if     pmode == "bypass" then desc = _("Traffic to listed ports goes directly; all other traffic goes through proxy.")
        elseif pmode == "only"   then desc = _("Traffic to listed ports goes through proxy; all other traffic goes directly.")
        else desc = _("Ports file; current port mode is not set in UCI.") end
      elseif chosen == bv4 then desc = _("IPv4 addresses/networks that will not be proxied.")
      elseif chosen == bv6 then desc = _("IPv6 addresses/networks that will not be proxied.")
      elseif chosen == so4 then desc = _("IPv4 sources that will go through proxy.")
      elseif chosen == so6 then desc = _("IPv6 sources that will go through proxy.")
      elseif chosen == sb4 then desc = _("IPv4 sources that will go directly.")
      elseif chosen == sb6 then desc = _("IPv6 sources that will go directly.") end

      local sel = {}
      sel[#sel+1] = "<div id='unified-editor' class='editor-wrap'>"
      sel[#sel+1] = "<div class='inline-row'><label>" .. _("File to edit") .. ":</label><select name='list_file' class='tpm-filesel'>"
      for __,o in ipairs(options) do
        local path, label, kind = o[1], o[2], o[3]
        local selattr = (path == chosen) and " selected" or ""
        local show = (kind=='none') or (smode=='only' and kind=='only') or (smode=='bypass' and kind=='bypass')
        local style = show and "" or " style=\"display:none\""
        sel[#sel+1] = string.format("<option value=\"%s\" data-src-kind=\"%s\"%s%s>%s — %s</option>",
          pcdata(path), pcdata(kind), selattr, style, pcdata(path), pcdata(label))
      end
      sel[#sel+1] = "</select><button class=\"cbi-button cbi-button-apply small-btn\" name=\"_uniedit_save\" value=\"1\">" .. _("Save file") .. "</button></div>"
      sel[#sel+1] = "<div style='margin:.2rem 0 .5rem 0; color:var(--tpm-muted)'>" .. pcdata(desc) .. "</div>"

      sel[#sel+1] = string.format("<input type='hidden' name='tpx_rev' value='%s'>", pcdata(posted and fval("tpx_rev") or safe_apply.rev(getu, chosen)))
      sel[#sel+1] = string.format("<textarea name='uniedit_text' rows='16' spellcheck='false' class='tpm-editor'>%s</textarea>", pcdata(content))

      sel[#sel+1] = string.format([[
<div id="uniedit_hint" style="margin-top:.35rem; color:var(--tpm-muted)"></div>
<script>
(function(){
  function qs(s){ return document.querySelector(s) }
  var ta = qs('textarea[name="uniedit_text"]');
  var fileSel = qs('#unified-editor select[name="list_file"]');
  var hint = qs('#uniedit_hint');
  var key = 'uniedit:' + (fileSel ? fileSel.value : '');
  var portsPath = %q; // UCI: main.ports_file

  function isIPv4(s){
    var m = s.match(/^(\d{1,3})(?:\.(\d{1,3})){3}$/); if(!m) return false;
    return s.split('.').every(function(n){ n=+n; return n>=0 && n<=255; });
  }
  function isIPv4CIDR(s){
    var m = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d|[1-2]\d|3[0-2])$/);
    return !!(m && isIPv4(m[1]));
  }
  function isIPv6(s){ return /:/.test(s); }
  function isIPv6CIDR(s){ return /:/.test(s) && /\/(\d|[1-9]\d|1[01]\d|12[0-8])$/.test(s); }

  function isPortLine(ln){
    var m = ln.match(/^(?:(tcp|udp|both):)?(\d{1,5})(?:-(\d{1,5}))?$/i);
    if(!m) return false;
    var from = +m[2], to = m[3] ? +m[3] : from;
    if(!(from >= 1 && from <= 65535)) return false;
    if(!(to   >= 1 && to   <= 65535)) return false;
    if(from > to) return false;
    return true;
  }

  function validate(){
    if(!ta||!hint) return;
    var bad = [], portsMode = (fileSel && fileSel.value === portsPath);
    var lines = ta.value.split(/\r?\n/);
    for(var i=0;i<lines.length;i++){
      var ln = (lines[i]||'').trim();
      if(!ln || ln[0]=='#' || ln[0]==';') continue;
      var ok = portsMode ? isPortLine(ln) : (isIPv4(ln) || isIPv4CIDR(ln) || isIPv6(ln) || isIPv6CIDR(ln));
      if(!ok) bad.push((i+1)+': '+ln);
    }
    if(bad.length){
      hint.style.color = 'var(--tpm-warn)';
      hint.innerHTML = (portsMode
        ? ']] .. pcdata(_("Suspicious lines in ports file")) .. [[ ('+bad.length+'):<br><code style="white-space:pre-wrap">'+bad.slice(0,10).join('\n')+(bad.length>10?'\n…':'')+'</code><br>]] .. pcdata(_("Expected")) .. [[: <code>80</code>, <code>tcp:443</code>, <code>udp:53</code>, <code>both:123</code>, <code>1000-2000</code>, <code>udp:6000-7000</code>.'
        : ']] .. pcdata(_("Suspicious lines")) .. [[ ('+bad.length+'):<br><code style="white-space:pre-wrap">'+bad.slice(0,10).join('\n')+(bad.length>10?'\n…':'')+'</code>');
      ta.style.outline = '2px solid var(--tpm-warn)';
    }else{
      hint.style.color = 'var(--tpm-muted)';
      hint.textContent = portsMode
        ? ']] .. pcdata(_("Ports format is valid: port/range, optionally prefixed with tcp:/udp:/both:.")) .. [['
        : ']] .. pcdata(_("Looks valid: IPv4/IPv6, optionally CIDR. Lines starting with # or ; are ignored.")) .. [[';
      ta.style.outline = '';
    }
  }

  function savePos(){
    try{
      var st = { scroll: ta.scrollTop, selStart: ta.selectionStart||0, selEnd: ta.selectionEnd||0 };
      localStorage.setItem(key, JSON.stringify(st));
    }catch(e){}
  }
  function restorePos(){
    try{
      var st = JSON.parse(localStorage.getItem(key)||'{}');
      if(typeof st.scroll === 'number') ta.scrollTop = st.scroll;
      if(typeof st.selStart === 'number' && typeof st.selEnd === 'number'){
        ta.selectionStart = st.selStart; ta.selectionEnd = st.selEnd;
      }
    }catch(e){}
  }

  if(ta){
    restorePos();
    ta.addEventListener('input', function(){ window.__xray_dirty = true; validate(); savePos(); });
    ta.addEventListener('scroll', savePos);
    ta.addEventListener('keyup', savePos);
    validate();
  }

  var sel = document.querySelector('#unified-editor select[name="list_file"]');
  if (!sel) return;
  sel.addEventListener('change', function(){
    if (window.__xray_guard && !window.__xray_guard()) { this.value = this.getAttribute('data-prev') || this.value; return; }
    var base = ']] .. pcdata(disp.build_url("admin","network","tproxy_manager").."?tab=tproxy") .. [[';
    var pm = (document.querySelector('select[name="tpx_port_mode"]')||{}).value || '';
    var sm = (document.querySelector('#tpx_src_mode')||{}).value || '';
    var jf = (document.querySelector('#json-editor select[name="json_file"]')||{}).value || '';
    var cf = (document.querySelector('#clash-editor select[name="clash_file"]')||{}).value || '';
    var url = base + '&tpx_port_mode=' + encodeURIComponent(pm) + '&tpx_src_mode=' + encodeURIComponent(sm);
    if (jf) url += '&json_file=' + encodeURIComponent(jf);
    if (cf) url += '&clash_file=' + encodeURIComponent(cf);
    url += '&list_file=' + encodeURIComponent(sel.value);
    location.href = url;
  });
  sel.setAttribute('data-prev', sel.value);


})();
</script>]], ports)

      -- DHCP leases picker
      local leases = {}
      for line in (read_file("/tmp/dhcp.leases").."\n"):gmatch("([^\n]*)\n") do
        local ts, mac, ip, host = line:match("^(%d+)%s+(%S+)%s+(%S+)%s+(%S+)")
        if ip and ip:match("^%d+%.%d+%.%d+%.%d+$") then
          leases[#leases+1] = { ip = ip, mac = mac, host = (host and host ~= "*" and host) or "" }
        end
      end
      sel[#sel+1] = "<details style='margin-top:.6rem'><summary style='cursor:pointer;font-weight:600'>" .. _("DHCP leases (quick add to src only/bypass v4)") .. "</summary>"
      sel[#sel+1] = "<div class='box' style='margin-top:.4rem'>"
      if #leases == 0 then
        sel[#sel+1] = "<div style='color:var(--tpm-muted)'>" .. _("No active leases.") .. "</div>"
      else
        sel[#sel+1] = "<div class='tpm-tablewrap'><table class='leases-table tpm-cards'><colgroup><col class='col-ip'><col class='col-host'><col class='col-mac'><col class='col-act'></colgroup><thead><tr><th>IP</th><th>" .. _("Name") .. "</th><th>MAC</th><th>" .. _("Actions") .. "</th></tr></thead><tbody>"
        for __, r in ipairs(leases) do
          sel[#sel+1] = string.format(
            "<tr><td data-th='IP'><code>%s</code></td><td data-th='" .. _("Name") .. "'>%s</td><td data-th='MAC'><code>%s</code></td>" ..
            "<td>" ..
            "<button class='cbi-button cbi-button-apply small-btn' name='_dhcp_add_only' value='%s' onclick='return window.__xray_guard?window.__xray_guard():true'>+ only</button> " ..
            "<button class='cbi-button cbi-button-action small-btn' name='_dhcp_add_bypass' value='%s' onclick='return window.__xray_guard?window.__xray_guard():true'>+ bypass</button>" ..
            "</td></tr>",
            pcdata(r.ip), pcdata(r.host or ""), pcdata(r.mac or ""), pcdata(r.ip), pcdata(r.ip)
          )
        end
        sel[#sel+1] = "</tbody></table></div>"
      end
      sel[#sel+1] = "</div></details>"

      sel[#sel+1] = "</div>"
      return table.concat(sel, "\n")
    end
  end

  -- Advanced
  do
    local dv = m:section(SimpleSection, _("Additional settings (collapsed panel)")):option(DummyValue, "_advanced")
    dv.rawhtml = true
    function dv.cfgvalue()
      local nft = getf("nft_table")
      local fwt = getf("fwmark_tcp")
      local fwu = getf("fwmark_udp")
      local rtt = getf("rttab_tcp")
      local rtu = getf("rttab_udp")

      local ports_file   = getf("ports_file")
      local bypass_v4    = getf("bypass_v4_file")
      local bypass_v6    = getf("bypass_v6_file")
      local src_o4       = getf("src_only_v4_file")
      local src_o6       = getf("src_only_v6_file")
      local src_b4       = getf("src_bypass_v4_file")
      local src_b6       = getf("src_bypass_v6_file")
      local loge         = flag("log_enabled")

      return ([[<div id="adv-wrap"><details>
        <summary><strong>%s</strong></summary>
        <div class="tpm-grid" style="margin-top:var(--tpm-2)">
          <label>%s</label><input type="checkbox" name="tpx_log_enabled" value="1" %s>

          <label>nft_table</label><input type="text" name="tpx_nft_table" value="%s">
          <label>fwmark_tcp</label><input type="text" name="tpx_fwmark_tcp" value="%s">
          <label>fwmark_udp</label><input type="text" name="tpx_fwmark_udp" value="%s">
          <label>rttab_tcp</label><input type="text" name="tpx_rttab_tcp" value="%s">
          <label>rttab_udp</label><input type="text" name="tpx_rttab_udp" value="%s">

          <label>ports_file</label><input type="text" name="tpx_ports_file" value="%s" title="%s">
          <label>bypass_v4_file</label><input type="text" name="tpx_bypass_v4_file" value="%s" title="%s">
          <label>bypass_v6_file</label><input type="text" name="tpx_bypass_v6_file" value="%s" title="%s">

          <label>src_only_v4_file</label><input type="text" name="tpx_src_only_v4_file" value="%s" title="%s">
          <label>src_only_v6_file</label><input type="text" name="tpx_src_only_v6_file" value="%s" title="%s">
          <label>src_bypass_v4_file</label><input type="text" name="tpx_src_bypass_v4_file" value="%s" title="%s">
          <label>src_bypass_v6_file</label><input type="text" name="tpx_src_bypass_v6_file" value="%s" title="%s">
        </div>
      </details></div]]):format(
        pcdata(_("Expand/collapse advanced parameters")),
        pcdata(_("Logging")),
        loge and "checked" or "",
        pcdata(nft), pcdata(fwt), pcdata(fwu), pcdata(rtt), pcdata(rtu),
        pcdata(ports_file), pcdata(ports_file), pcdata(bypass_v4), pcdata(bypass_v4), pcdata(bypass_v6), pcdata(bypass_v6),
        pcdata(src_o4), pcdata(src_o4), pcdata(src_o6), pcdata(src_o6), pcdata(src_b4), pcdata(src_b4), pcdata(src_b6), pcdata(src_b6)
      )
    end
  end

  -- Backup / Restore handlers (apply/cancel act on an already-uploaded
  -- pending import; the upload itself happens on a separate controller
  -- action - see luci/controller/tproxy_manager.lua - because it needs to
  -- register its own setfilehandler before this page's very first
  -- http.formvalue() call, which already happens in manage.lua before this
  -- module even runs.)
  -- CSRF gate for the two handlers that actually mutate /etc. LuCI's own
  -- test_post_security() does not run for this page (its form() target only
  -- arms it when cbi.submit is present), so a cross-site POST carrying just
  -- _backup_apply=1 + a guessed backup_token would otherwise bypass the
  -- whole review-before-apply step. Checked against the same
  -- disp.context.authtoken the upload form embeds.
  -- formvalue() returns a TABLE when a field arrives more than once. Comparing
  -- that against a string is always false, so a duplicated token would read as
  -- a forged one; accept it when every submitted copy matches.
  local function backup_csrf_ok()
    local expected = tostring((disp.context and disp.context.authtoken) or "")
    if expected == "" then return false end
    local given = http.formvalue("token")
    if type(given) == "table" then
      if #given == 0 then return false end
      for __, v in ipairs(given) do
        if v ~= expected then return false end
      end
      return true
    end
    return given == expected
  end

  -- Recovery from a transaction that was interrupted mid-apply. The snapshot
  -- store survives (it lives on persistent storage and carries a KEEP marker),
  -- but until now nothing could act on it from the UI: the files stayed
  -- half-written and the only record sat in a directory nobody looks at.
  if http.formvalue("_rollback_recover") ~= nil then
    if not backup_csrf_ok() then
      set_info(nil); set_err(_("Request was rejected: invalid or missing CSRF token."))
    else
      local dir = trim(http.formvalue("_rollback_recover"))
      local ok_r, failed = utils.rollback_recover(dir)
      if ok_r then
        set_err(nil)
        set_info(_("The interrupted change was rolled back; the previous state is restored."))
      else
        set_info(nil)
        set_err(string.format(
          _("Could not restore the previous state of: %s. The snapshot is kept at %s."),
          table.concat(failed or {}, ", "), dir))
      end
    end
    redirect_here("tproxy"); return m
  end

  if http.formvalue("_rollback_discard") ~= nil then
    if not backup_csrf_ok() then
      set_info(nil); set_err(_("Request was rejected: invalid or missing CSRF token."))
    elseif utils.rollback_discard(trim(http.formvalue("_rollback_discard"))) then
      set_err(nil); set_info(_("The kept snapshot was discarded; the current state is left as it is."))
    else
      set_info(nil); set_err(_("Failed to save settings."))
    end
    redirect_here("tproxy"); return m
  end

  if http.formvalue("_backup_apply") == "1" then
    if not backup_csrf_ok() then
      set_info(nil)
      set_err(_("Session validation failed, please reload this page and try again."))
      redirect_here("tproxy")
      return m
    end
    local token = trim(http.formvalue("backup_token") or "")
    local services = backup.engine_services()
    local ok, touched_or_err, perm_warning, dpi_record = backup.apply(token)
    if ok then
      -- Report only services that actually came back up, and surface the
      -- ones that failed separately: a restored config paired with a dead
      -- engine is exactly the state the admin must not mistake for success.
      local dpi_changed, dpi_reason = backup.restore_dpi(dpi_record)
      if dpi_changed then touched_or_err.xray = true end
      local restarted, failed = backup.restart_services(touched_or_err, services)
      if dpi_reason then
        failed[#failed + 1] = _("DPI bypass") .. " (" .. require("tproxy_manager.dpi_view").reason_text(dpi_reason, _) .. ")"
      end

      local msg = string.format(
        _("Backup restored. Restarted: %s"),
        #restarted > 0 and table.concat(restarted, ", ") or _("nothing (no service-affecting changes)")
      )
      -- The permissions warning is a real, actionable outcome of the
      -- restore: files were written but could not be locked down. It used
      -- to be returned and then dropped on the floor here.
      if perm_warning and perm_warning ~= "" then
        msg = msg .. "\n" .. string.format(_("Warning: %s"), perm_warning)
      end
      if #failed > 0 then
        set_info(nil)
        set_err(msg .. "\n" .. string.format(_("Failed to restart: %s"), table.concat(failed, ", ")))
      elseif perm_warning and perm_warning ~= "" then
        set_info(nil)
        set_err(msg)
      else
        set_err(nil)
        set_info(msg)
      end
    else
      set_info(nil)
      set_err(touched_or_err or _("Failed to restore backup."))
    end
    redirect_here("tproxy")
    return m
  end
  if http.formvalue("_backup_cancel") == "1" then
    if not backup_csrf_ok() then
      set_info(nil)
      set_err(_("Session validation failed, please reload this page and try again."))
      redirect_here("tproxy")
      return m
    end
    backup.cancel(trim(http.formvalue("backup_token") or ""))
    set_err(nil)
    set_info(_("Backup restore cancelled."))
    redirect_here("tproxy")
    return m
  end

  -- Backup / Restore UI
  do
    local function render_uci_diff(u)
      local rows = {}
      for __, e in ipairs(u.changed) do
        rows[#rows + 1] = string.format(
          "<div class='bkdiff-kv'><code>%s</code>: <span class='bkdiff-del'>%s</span> &rarr; <span class='bkdiff-add'>%s</span></div>",
          pcdata(e.key), pcdata(e.old), pcdata(e.new))
      end
      for __, e in ipairs(u.added) do
        rows[#rows + 1] = string.format(
          "<div class='bkdiff-kv'><code>%s</code>: <span class='bkdiff-add'>%s</span> (%s)</div>",
          pcdata(e.key), pcdata(e.new), pcdata(_("new")))
      end
      for __, e in ipairs(u.removed) do
        -- UCI is restored as an exact snapshot (unlike files, which are
        -- never deleted just for being absent from the backup) - an option
        -- missing from the backup really will be removed by Apply.
        rows[#rows + 1] = string.format(
          "<div class='bkdiff-kv'><code>%s</code>: %s (%s)</div>",
          pcdata(e.key), pcdata(e.old), pcdata(_("will be removed")))
      end
      return table.concat(rows)
    end

    local function render_file_diff(f)
      if f.status == "added" then
        return "<div class='bkdiff-file'><code>" .. pcdata(f.path) .. "</code> &mdash; " ..
          pcdata(_("new file, will be created")) .. "</div>"
      end
      if f.status == "removed" then
        return "<div class='bkdiff-file'><code>" .. pcdata(f.path) .. "</code> &mdash; " ..
          pcdata(_("not part of this backup, will be left untouched")) .. "</div>"
      end
      if not f.diff then
        return "<div class='bkdiff-file'><code>" .. pcdata(f.path) .. "</code> &mdash; " ..
          pcdata(string.format(_("changed (%d -> %d lines, too large to show inline)"), f.old_lines or 0, f.new_lines or 0)) ..
          "</div>"
      end
      local rows = {}
      for __, tok in ipairs(f.diff) do
        if tok.tag ~= "same" then
          rows[#rows + 1] = "<div class='" .. backup_diff_line_class(tok.tag) .. "'>" ..
            (tok.tag == "add" and "+ " or "- ") .. pcdata(tok.text) .. "</div>"
        end
      end
      if #rows == 0 then return "" end
      return "<div class='bkdiff-file'><code>" .. pcdata(f.path) .. "</code><div class='bkdiff-lines'>" ..
        table.concat(rows) .. "</div></div>"
    end

    local function render_backup_diff(diff, token)
      local total = 0
      local sections = {}
      for __, id in ipairs(diff.order) do
        local mod = diff.modules[id]
        local uci_html = render_uci_diff(mod.uci)
        local file_parts = {}
        -- "removed" files are shown but not counted: Apply leaves them exactly
        -- as they are, so counting them would advertise changes that this
        -- restore never makes.
        local applied_files = 0
        for __, f in ipairs(mod.files) do
          local html = render_file_diff(f)
          if html ~= "" then
            file_parts[#file_parts + 1] = html
            if f.status ~= "removed" then applied_files = applied_files + 1 end
          end
        end
        local n = #mod.uci.changed + #mod.uci.added + #mod.uci.removed + applied_files
        if n > 0 then
          total = total + n
          sections[#sections + 1] = string.format(
            "<details class='bkdiff-mod' open><summary>%s (%d)</summary>%s%s</details>",
            pcdata(BACKUP_MODULE_LABELS[id] or id), n, uci_html, table.concat(file_parts)
          )
        end
      end

      -- ONLY the pending-import id. The CSRF token is already emitted by the
      -- enclosing CBI form, and adding a second field with the same name made
      -- the browser submit `token` twice: http.formvalue("token") then returns a
      -- table, LuCI's own check compares it against a string, and every click
      -- died with "the submitted security token is invalid or already expired".
      -- curl tests sent a single value and never reproduced it.
      local hidden_token = string.format(
        "<input type='hidden' name='backup_token' value='%s'>", pcdata(token))

      if total == 0 then
        return string.format(
          "<div class='msg info' style='margin-top:.5rem'>%s<div style='margin-top:.4rem'>%s" ..
          "<button class='cbi-button' name='_backup_cancel' value='1'>%s</button></div></div>",
          pcdata(_("No differences found - current settings already match this backup.")),
          hidden_token, pcdata(_("Close"))
        )
      end

      return string.format([[<div class='box editor-wrap' style='margin-top:.5rem'>
        <p><strong>%s</strong></p>
        %s
        <div style="margin-top:.6rem">
          %s
          <button class="cbi-button cbi-button-apply" name="_backup_apply" value="1"
            onclick="return confirm('%s')">%s</button>
          <button class="cbi-button cbi-button-reset" name="_backup_cancel" value="1">%s</button>
        </div>
      </div>]],
        pcdata(string.format(_("%d change(s) will be applied:"), total)),
        table.concat(sections),
        hidden_token,
        pcdata(_("Apply this backup? Current settings shown above will be overwritten.")),
        pcdata(_("Apply")),
        pcdata(_("Cancel"))
      )
    end

    local sec = m:section(SimpleSection)
    local dv = sec:option(DummyValue, "_backup"); dv.rawhtml = true
    function dv.cfgvalue()
      backup.cleanup_stale()

      -- Interrupted transactions are surfaced here, with their manifest and the
      -- two actions that resolve them. Detection is also logged, so an operator
      -- who never opens this page still finds out.
      local orphan_html = ""
      do
        local orphans = utils.rollback_orphans()
        if #orphans > 0 then
          local parts = {}
          for _idx, o in ipairs(orphans) do
            local files = {}
            for _fi, f in ipairs(o.files) do
              files[#files + 1] = "<div class='bkdiff-file'><code>" .. pcdata(f.path) .. "</code>" ..
                (f.exists and "" or (" &mdash; " .. pcdata(_("was absent")))) .. "</div>"
            end
            parts[#parts + 1] = string.format(
              "<div class='box' style='margin:.4rem 0'><div><strong>%s</strong></div>" ..
              "<div style='font-size:.85em;margin:.2rem 0'><code>%s</code></div>" ..
              "<div style='font-size:.9em;margin:.2rem 0'>%s</div>%s" ..
              "<div class='inline-row' style='margin-top:.4rem'>" ..
              "<button class='cbi-button cbi-button-apply' name='_rollback_recover' value='%s'>%s</button>" ..
              "<button class='cbi-button cbi-button-remove' name='_rollback_discard' value='%s'" ..
              " onclick=\"return confirm('%s')\">%s</button></div></div>",
              pcdata(_("An earlier change was interrupted before it finished")),
              pcdata(o.dir), pcdata(o.reason or ""), table.concat(files),
              pcdata(o.dir), pcdata(_("Restore the previous state")),
              pcdata(o.dir), pcdata(_("Discard the kept snapshot and keep the current state?")),
              pcdata(_("Discard")))
          end
          orphan_html = "<div class='msg err' style='margin-top:.5rem'>" ..
            pcdata(_("These files may be half-written. Restore the previous state, or discard the snapshot to keep what is on disk now.")) ..
            "</div>" .. table.concat(parts)
        end
      end

      local token = trim(fval("backup_token") or "")
      local export_url = disp.build_url("admin", "network", "tproxy_manager_backup_export")
      local upload_url = disp.build_url("admin", "network", "tproxy_manager_backup_upload")

      local diff_html = ""
      if token ~= "" then
        local diff, err = backup.diff(token)
        diff_html = diff and render_backup_diff(diff, token)
          or ("<div class='msg err' style='margin-top:.5rem'>" ..
              pcdata(err or _("Pending import not found or expired.")) .. "</div>")
      end

      -- The interrupted-transaction warning is emitted OUTSIDE the collapsed
      -- <details>: it describes files that may be half-written right now, and a
      -- warning nobody sees until they expand a section is not a warning.
      return orphan_html .. string.format([[<div id="backup-wrap"><details>
        <summary><strong>%s</strong></summary>
        <style>
          .bkdiff-mod{margin:var(--tpm-1) 0;padding:var(--tpm-1) var(--tpm-3);border:1px solid var(--tpm-line);border-radius:.4rem}
          .bkdiff-mod summary{cursor:pointer;font-weight:600}
          .bkdiff-kv{font-family:var(--tpm-mono);font-size:var(--tpm-fs-code);margin:.15rem 0}
          .bkdiff-file{margin:var(--tpm-2) 0}
          .bkdiff-file code{font-size:var(--tpm-fs-code)}
          .bkdiff-lines{font-family:var(--tpm-mono);font-size:var(--tpm-fs-meta);white-space:pre-wrap;background:var(--tpm-neutral-tint);border-radius:.3rem;padding:var(--tpm-1) var(--tpm-2);margin-top:var(--tpm-1)}
          .bkdiff-add{color:var(--tpm-ok);background:var(--tpm-ok-tint)}
          .bkdiff-del{color:var(--tpm-bad);background:var(--tpm-bad-tint)}
        </style>
        <div style="padding:.4rem 0">
          <p class="cbi-value-description">%s</p>
          <a class="cbi-button cbi-button-action" href="%s">%s</a>
          <a class="cbi-button cbi-button-action" href="%s"
             onclick="return (window.__xray_guard?window.__xray_guard():true)">%s</a>
          %s
        </div>
      </details></div>]],
        pcdata(_("Backup / Restore")),
        pcdata(_("Export a full backup of TPROXY, engine configs, GEO sources and Watchdog data, or restore one after reviewing exactly what would change.")),
        pcdata(export_url), pcdata(_("Export backup")),
        pcdata(upload_url), pcdata(_("Import backup...")),
        diff_html
      )
    end
  end

  -- Save, apply and restart. One request does one thing: which one is decided here, not by
  -- hidden fields of a script.
  local function refuse(text) set_info(nil); set_err(text) end
  local function saved(r, code, why, text)
    if not r then
      -- The page is drawn again with what was typed.
      refuse(safe_view.error_text(code, why, _))
      return
    end
    local fresh = require("luci.model.uci").cursor()
    local un = safe_apply.unapplied(function(k) return fresh:get(PKG, "main", k) end)
    set_err(nil)
    set_info(text .. (un and #un > 0 and "\n" .. _("Saved, not applied: the running rules still use the previous settings.") or ""))
    redirect_here("tproxy")
  end

  -- The list open in the editor: which setting names it, and the text of the request.
  local LIST_KEYS = { "ports_file", "bypass_v4_file", "bypass_v6_file", "src_only_v4_file", "src_only_v6_file", "src_bypass_v4_file", "src_bypass_v6_file" }
  local function posted_list()
    local path = fval("list_file")
    if path == "" or type(http.formvalue("uniedit_text")) ~= "string" then return nil end
    -- Only the configured paths, or a forged request could write to any file.
    for __, key in ipairs(LIST_KEYS) do
      if getu(key) == path then
        return { key = key, path = path, text = (http.formvalue("uniedit_text"):gsub("\r\n", "\n")) }
      end
    end
    return nil, _("Invalid list_file: not one of the configured list paths.")
  end

  -- All settings of the form as a spec for safe_apply, or nil and what is wrong.
  local function posted_settings()
    local set = {}
    for __, k in ipairs({ "nft_table", "fwmark_tcp", "fwmark_udp", "rttab_tcp", "rttab_udp" }) do set[k] = trim(fval("tpx_" .. k)) end
    for __, k in ipairs(LIST_KEYS) do set[k] = trim(fval("tpx_" .. k)) end
    if http.formvalue("tpx_split") ~= nil then
      set.tproxy_port_tcp, set.tproxy_port_udp = fval("tpx_port_tcp"), fval("tpx_port_udp")
      if not (is_port(set.tproxy_port_tcp) and is_port(set.tproxy_port_udp)) then
        return nil, _("TCP/UDP split is enabled: both ports must be set in range 1..65535.")
      end
      if is_port(http.formvalue("tpx_port") or "") then set.tproxy_port = http.formvalue("tpx_port") end
    else
      set.tproxy_port, set.tproxy_port_tcp, set.tproxy_port_udp = http.formvalue("tpx_port") or "", false, false
      if not is_port(set.tproxy_port) then return nil, _("Common port is required (1..65535).") end
    end
    if not is_nft_table_name(set.nft_table) then return nil, _("Invalid nft_table name. Use a safe name, for example tp_mgr.") end
    if not is_fwmark(set.fwmark_tcp) or not is_fwmark(set.fwmark_udp) then
      return nil, _("fwmark_tcp/fwmark_udp must be decimal numbers or hex values like 0x1.")
    end
    if not is_uint(set.rttab_tcp, 1) or not is_uint(set.rttab_udp, 1) then return nil, _("rttab_tcp/rttab_udp must be positive integers.") end
    for __, k in ipairs(LIST_KEYS) do
      if not is_abs_path(set[k]) then
        return nil, _("Invalid path for") .. " " .. k .. _(". Expected an absolute path without extra whitespace.")
      end
    end

    -- Devices of the system and those configured before: a VPN may be down right now.
    local selected, seen = {}, {}
    local function take(d)
      if seen[d] or d == "lo" or http.formvalue("tpx_if_" .. d) == nil then return true end
      seen[d] = true; selected[#selected + 1] = d
      return is_iface_name(d)
    end
    for __, d in ipairs((sys.net and sys.net.devices and sys.net.devices()) or {}) do
      if not d:match("^wwan") and not take(d) then return nil, _("Invalid interface name:") .. " " .. d end
    end
    for d in getu("ifaces"):gmatch("[^%s,]+") do
      if not take(d) then return nil, _("Invalid interface name:") .. " " .. d end
    end
    set.ifaces = #selected > 0 and table.concat(selected, " ") or false
    set.ipv6_enabled = http.formvalue("tpx_ipv6_enabled") and "1" or "0"
    set.log_enabled = http.formvalue("tpx_log_enabled") and "1" or "0"
    local pm, sm = fval("tpx_port_mode"), fval("tpx_src_mode")
    set.port_mode = (pm == "bypass" or pm == "only") and pm or false
    set.src_mode = (sm == "off" or sm == "only" or sm == "bypass") and sm or false

    local list, why = posted_list()
    if why then return nil, why end
    if list and set[list.key] ~= list.path then
      -- The setting now names another file. A new one gets the text of the editor; one
      -- that exists keeps its own, which nobody has seen here.
      local target = set[list.key]
      if fs.stat(target) then
        if list.text ~= read_file(list.path) then
          return nil, string.format(_("%s already exists. Save the new path first, then open and edit that file."), target)
        end
        list = nil
      else
        list.path = target
      end
    end
    return { set = set, engine = proxy_engine, list = list, rev = fval("tpx_rev"), rev_list = fval("list_file") }
  end

  local function handle_post()
    if http.getenv("REQUEST_METHOD") ~= "POST" then return end
    local ACTIONS = { "_cancel_tproxy_main", "_dhcp_add_only", "_dhcp_add_bypass", "_save_tproxy_main", "_uniedit_save", "_trial_prepare", "_tproxy_restart" }
    local action, value
    for __, name in ipairs(ACTIONS) do
      local v = http.formvalue(name)
      if v ~= nil and v ~= "" then
        if action or type(v) == "table" then
          refuse(_("The request asks for several actions at once. Nothing was changed."))
          return
        end
        action, value = name, v
      end
    end
    if not action then return end
    -- A redirect turns the request into a page that reads the settings again.
    if action == "_cancel_tproxy_main" then
      set_err(nil); set_info(nil)
      redirect_here("tproxy"); return
    end
    if not backup_csrf_ok() then
      refuse(_("Request was rejected: invalid or missing CSRF token."))
      return
    end

    if action == "_dhcp_add_only" or action == "_dhcp_add_bypass" then
      if not is_ipv4(value) then
        refuse(_("DHCP quick-add: invalid IPv4 address."))
        redirect_here("tproxy"); return
      end
      local key = action == "_dhcp_add_only" and "src_only_v4_file" or "src_bypass_v4_file"
      local path = getu(key)
      local rev, body = safe_apply.rev(getu, path), read_file(path)
      for line in (body .. "\n"):gmatch("([^\n]*)\n") do
        if trim(line) == value then
          set_err(nil); set_info(string.format(_("%s is already listed in %s"), value, path))
          redirect_here("tproxy"); return
        end
      end
      if body ~= "" and not body:match("\n$") then body = body .. "\n" end
      local r, code, why = safe_apply.save({ list = { key = key, path = path, text = body .. value .. "\n" }, rev = rev, rev_list = path })
      if not r then redirect_here("tproxy") end
      saved(r, code, why, string.format(key == "src_only_v4_file" and _("Added %s to src_only_v4_file: %s") or _("Added %s to src_bypass_v4_file: %s"), value, path))
      return
    end

    if action == "_uniedit_save" then
      local list, bad = posted_list()
      if not list then refuse(bad or _("Failed to save settings.")); return end
      local r, code, why = safe_apply.save({ list = list, rev = fval("tpx_rev"), rev_list = list.path })
      saved(r, code, why, _("List file saved:") .. " " .. list.path)
      return
    end

    if action == "_tproxy_restart" then
      local marker = "__TPM_RC__:"
      local out = sys.exec(string.format("/usr/bin/tproxy-manager.sh reapply 2>&1; printf '\\n%s%%s' \"$?\"", marker)) or ""
      local rc = tonumber(out:match(marker .. "([%-%d]+)%s*$")) or 1
      if rc == 0 then
        set_err(nil); set_info(_("TPROXY: service restarted"))
      else
        -- The service's own words: they name the file and line of a wrong entry.
        out = trim((out:gsub("\n?" .. marker .. "[%-%d]+%s*$", "")))
        refuse(_("TPROXY: the rules were not built again; the previous ones stay.") .. (out ~= "" and "\n" .. out or ""))
      end
      redirect_here("tproxy"); return
    end

    local spec, bad = posted_settings()
    if not spec then refuse(bad); return end
    if action == "_save_tproxy_main" then
      local r, code, why = safe_apply.save(spec)
      saved(r, code, why, _("TPROXY settings saved"))
    else
      -- Drawn without a redirect: the banner shows what will change, the form keeps it.
      local t, code, why = safe_apply.prepare(spec)
      if t then set_err(nil); set_info(nil) else refuse(safe_view.error_text(code, why, _)) end
    end
  end
  handle_post()

  -- Save/Cancel row
  do
    local ss = m:section(SimpleSection)
    local dv = ss:option(DummyValue, "_savecancel_row"); dv.rawhtml = true
    function dv.cfgvalue()
      return [[
<div class="inline-row">
  <button class="cbi-button cbi-button-apply" name="_trial_prepare" value="1">]] .. pcdata(_("Apply with confirmation")) .. [[</button>
  <button class="cbi-button cbi-button-action" name="_save_tproxy_main" value="1">]] .. pcdata(_("Save without applying")) .. [[</button>
  <button class="cbi-button cbi-button-reset" name="_cancel_tproxy_main" value="1">]] .. pcdata(_("Discard edits")) .. [[</button>
</div>]]
    end
    -- Raw markup, handled by handle_post(): with render() of a CBI button disabled its
    -- `cbid.*` field never reaches the request.
  end

  -- The shared err/info banner is already rendered by manage.lua at the
  -- bottom of the page (single render point for all tabs, see "Messages are
  -- rendered at the bottom to keep module layout stable") — rendering it
  -- again here only duplicated the same message twice on screen.
end

return { render = render }
