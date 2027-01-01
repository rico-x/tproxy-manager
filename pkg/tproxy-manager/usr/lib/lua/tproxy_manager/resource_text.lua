-- Words for resource routing: reasons of refusals, notes, and the answer to "why this
-- way?". English texts are the keys of the translation.

local net = require "tproxy_manager.resource_net"
local model = require "tproxy_manager.resource_model"

local M = {}

local function same(s) return s end

-- Reasons by their code. %s: the detail.
local function texts(_)
  return {
    -- entries and import
    wildcard = _("write domain:example.com for a name with everything under it"),
    name = _("not a valid name"), address = _("not a valid address"), mask = _("not a valid mask"),
    host_bits = _("the address has bits outside its mask"), everything = _("this would match every address"),
    long = _("too long"), category = _("not a valid GEO category"), keyword = _("a keyword needs at least three letters or digits"),
    regexp = _("this expression is too general or too long"), include = _("not a valid list id"), unsupported = _("this form is not supported"),
    exclude_kind = _("only names, addresses and categories can be excluded"),
    import_large = _("the text is too large"), list_large = _("the list has too many entries"), entries_many = _("the lists have more than %s entries together"),
    -- settings
    no_file = _("the file %s does not exist"), not_read = _("the file %s cannot be read"), value = _("a value that is not allowed: %s"),
    saved = _("the saved settings cannot be read, nothing was changed; restore %s from a backup or remove it"),
    version = _("the file is damaged or was made by another version"), file_large = _("the settings file is too large"),
    too_many = _("too many items, the limit is %s"), id = _("a wrong or repeated id"), entry = _("wrong entry: %s"),
    dedicated = _("wrong dedicated network: %s"), list_empty = _("the list is empty"), device_address = _("wrong address of the device: %s"),
    device_mac = _("wrong MAC address of the device: %s"), device_large = _("the device has too many addresses"), device_empty = _("the device has no address"),
    profile_args = _("the options of the profile are not accepted (%s)"), profile_protocol = _("choose TCP, UDP or both for the profile"),
    mode = _("unknown mode"), no_list = _("the list does not exist"), no_device = _("the device does not exist"), no_profile = _("the profile does not exist"),
    check_url = _("the control address is not valid; parameters are not allowed"), check_status = _("the expected status is not valid"),
    check_marker = _("give a text the right answer contains: a status alone proves nothing"),
    -- lists
    cycle = _("the list includes itself"), include_excludes = _("an included list has exclusions of its own"),
    exclude_pattern = _("names cannot be excluded from keywords and expressions exactly"), exclude_many = _("too many excluded names"),
    mixed_excludes = _("names and addresses exclude each other in one list; split it into a list of names and a list of addresses"),
    nothing_left = _("nothing is left of the list after the exclusions"),
    geo_missing = _("the GEO file is missing (%s)"), geo_damaged = _("the GEO file is damaged (%s)"), geo_category = _("the GEO file has no category %s"),
    geo_large = _("the category %s is too large"), geo_reverse = _("the category %s means everything except its networks"), geo_empty = _("the category %s is empty"),
    -- plan
    no_policies = _("no rule is switched on"), profile_other_protocol = _("the profile does not handle %s"),
    engine_cannot = _("the active engine cannot do this (%s); such rules need Xray, the others work with addresses before TPROXY only"),
    strict_ipv6 = _("IPv6 does not go through TPROXY, so the resource would be reached directly; switch IPv6 on in TPROXY or limit the rule to IPv4"),
    unreachable_ipv6 = _("IPv6 does not go through TPROXY, so the rule would never work"),
    strict_bypass = _("%s is excluded from TPROXY and would go out directly; remove the exclusion first"),
    unreachable = _("all addresses of the rule are excluded from TPROXY (%s)"),
    offload = _("flow offloading is on: packets would go past the handler. Switch it off or let the rule work in the engine"),
    early_addresses = _("a decision before TPROXY needs addresses in the list"),
    early_dedicated = _("%s is not among the dedicated networks of the list; a shared address would let other resources out as well"),
    early_fakeip = _("%s belongs to the addresses a DNS of an engine may give out instead of the real ones"),
    early_strict_names = _("a list that must use the proxy (%s) is told by names, which are not seen before TPROXY; confirm that these addresses carry nothing protected or blocked"),
    early_bans = _("the config of Xray blocks some resources, which is not seen before TPROXY; confirm that these addresses carry nothing protected or blocked"),
    early_banned = _("the config of Xray blocks %s"), dns_unsupported = _("answers of the DNS cannot be read: the package ucode-mod-socket is not installed"),
    dns_excludes = _("a list with exclusions of names cannot take addresses from the DNS"), dns_names = _("the list has no names to take addresses for: patterns do not count"),
    dns_patterns = _("patterns of the list are not used for addresses from the DNS, such names are decided in the engine"), dns_pool = _("answers of the DNS are used only within dedicated networks, name them"),
    too_many_profiles = _("no more than %s profiles can work at once"), too_many_classes = _("too many combinations of devices, families and addresses (%s)"),
    core_config = _("the config of Xray could not be read: %s"), core_inbound = _("Xray has no TPROXY input for %s on the port from the settings"),
    core_inbound_tag = _("the TPROXY input of Xray for %s has no tag"),
    core_sniffing = _("names are not recognised for %s: switch sniffing on in the TPROXY input of Xray (http and tls for TCP, quic for UDP)"),
    core_tag_taken = _("the config of Xray already uses the name %s"), core_default = _("the first output of Xray has no tag"),
    core_no_proxy = _("Xray has no output named proxy that leads to a server"), core_api = _("switching to the reserve needs the management socket of Xray, which the config does not have"),
    core_block_order = _("in the rules of Xray a blocking rule comes after an allowing one (rules %s); move the blocking rules to the beginning"),
    core_strategy = _("domainStrategy IPIfNonMatch does not go together with a list of names that must use the proxy; use AsIs or IPOnDemand"),
    core_refused = _("Xray does not accept the result: %s"), nft_refused = _("nft does not accept the rules: %s"),
    no_zapret = _("zapret2 is not installed in /opt/zapret2"), no_queue = _("the kernel module for packet queues is not loaded (kmod-nft-queue)"),
    no_memory = _("too little free memory (%s KB)"), profile_refused = _("nfqws2 does not accept the options of the profile"),
    mark_conflict = _("another program changes the marks of connections: %s"), mark_bits = _("not enough free bits in packet marks (%s)"),
    foreign_queue = _("another program sends these packets to its own queue: %s"), queue_busy = _("no free packet queue"), ports_busy = _("no free port"),
    tproxy_off = _("TPROXY is stopped; start it first"),
    unreadable = _("not a valid client or address"),
    edited = _("the settings were changed elsewhere since this page was opened; reload it and repeat your changes"),
    record = _("the record of what is applied is damaged; apply the settings again"),
    needs_trial = _("the rules for the router would change as well; open Resource routing and apply them there"),
    not_asked = _("the request could not be handed over, nothing was started: there may be no free memory"),
    not_running = _("resource routing does not work now; apply the settings first"),
    not_agreed = _("confirm that the resource may see the address of your provider"),
    not_written = _("%s could not be written"), not_restored = _("the earlier contents of %s could not be put back; apply the rules again on the page Resource routing"),
    geo_grown = _("a category that goes out directly has grown a lot (%s); switch its rule off, update, and look at the rule again"),
    -- notes
    no_tcp = _("the profile does not handle TCP: such connections use the reserve, or are refused without one"),
    no_udp = _("the profile does not handle UDP: such connections use the reserve, or are refused without one"),
    check_udp = _("a check asks over TCP and says nothing about this rule, which is for UDP: it is not checked and does not change its way by itself, only when the handler stops"),
    bypass = _("%s is excluded from TPROXY, the rule does not reach it"),
    other_family = _("the rule does not cover IPv%s, there everything is as before"),
    strict_ports = _("ports excluded in TPROXY go out directly, also to this resource"),
    strict_sources = _("devices that TPROXY leaves out reach this resource directly"),
    early_before_names = _("addresses are decided before TPROXY, earlier than the names of the rule %s"),
    dns_after_names = _("its addresses from the DNS are not used before TPROXY: the rule %s goes by names and comes first, the engine decides by the name of each connection"),
    dns_after_bans = _("its addresses from the DNS are not used before TPROXY: the config of Xray blocks %s, the engine decides by the name of each connection"),
    direct_shows_address = _("the resource will see the address of your provider"),
    device_by_address = _("the device %s is known by its address only; if the router gives that address to another device, the permission goes with it. A MAC address is safer"),
    unknown_names = _("a connection that does not tell its name cannot be told from a protected one: it goes to the proxy, also where the config of Xray would let it out directly"),
  }
end

local cached = {}
-- e: { code, id, detail }.
function M.reason(e, _)
  _ = _ or same
  cached[_] = cached[_] or texts(_)
  local text = cached[_][e[1]] or tostring(e[1])
  if text:find("%%s") then text = text:gsub("%%s", function() return tostring(e[3] or "") end) end
  return (e[2] and e[2] ~= "" and e[2] .. ": " or "") .. text
end

-- Parts of resource routing that are not there, or still there, as resource_build.missing()
-- and left() name them.
local function part_texts(_)
  return {
    record = _("the record of what is applied"), generation = _("the rules of revision %s"), table = _("the firewall table"),
    handler = _("the handler of queue %s"), names = _("the process that reads the answers of the DNS"),
    service = _("the service did not start"), autostart = _("the service will not start with the router"),
    watch = _("the process that switches rules to their reserve does not run"),
    watch_stuck = _("the process that switches rules to their reserve does not respond"),
    watch_old = _("the process that switches rules to their reserve has not taken the new rules yet"),
    left_table = _("the firewall table is still there"), left_rules = _("the rules in TPROXY are still there"),
    left_handler = _("the handler of queue %s still runs"), left_names = _("the process that reads the answers of the DNS still runs"),
    left_watch = _("the process that switches rules to their reserve still runs"), left_autostart = _("the service still starts with the router"),
    left_core = _("Xray may still work with the rules"), left_unread = _("the state of the rules could not be read"),
  }
end
-- A line of such names, also after "resource routing: not ...: ", in words. Any other line: nil.
function M.parts(line, _)
  _ = _ or same
  local head, rest = line:match("^resource routing: (not [%l ]+): (.+)$")
  local heads = { ["not started"] = _("Resource routing did not start: %s"), ["not switched off"] = _("Resource routing could not be switched off: %s") }
  if head and not heads[head] then return nil end
  local texts, out = part_texts(_), {}
  for one in (rest or line):gmatch("[^,]+") do
    local name, detail = one:match("^%s*([%l_]+) ?(%w*)$")
    local text = name and texts[name]
    if not text or (detail ~= "") ~= (text:find("%%s") ~= nil) then return nil end
    out[#out + 1] = (text:gsub("%%s", detail))
  end
  local said = table.concat(out, "; ")
  return head and (heads[head]:gsub("%%s", function() return said end)) or said
end

--------------------------------------------------------------------------
-- Why this way
--------------------------------------------------------------------------

-- What would be done with a connection. Nothing is sent and nothing is looked up. q:
-- { source, address, name, proto, mac }. Returns the decision with names for the page.
function M.ask(config, geo, q)
  local source, sf = net.ip(q.source)
  local address, fam = net.ip(q.address)
  local name = q.name and q.name ~= "" and net.name(q.name) or nil
  if not source or not address or sf ~= fam or q.name and q.name ~= "" and not name then return nil, { { "unreadable" } } end
  local built, bad = model.build(config, geo, { names = name ~= nil, nets = true })
  if not built then return nil, bad end
  local flow = { source = source, address = address, family = fam, proto = q.proto == "udp" and "udp" or "tcp", mac = q.mac and q.mac:lower(), name = name }
  local d = model.decide(built, flow)
  d.flow, d.model = flow, built
  return d
end

function M.explain(config, geo, q, _)
  _ = _ or same
  local d, bad = M.ask(config, geo, q)
  if not d then return nil, bad end
  local policies, lists = model.by_id(config.policies), model.by_id(config.lists)
  local out = {}
  local function line(label, text) out[#out + 1] = label .. ": " .. text end
  local ways = { direct = _("directly"), zapret = _("directly through zapret2"), proxy = _("through the proxy"), refuse = _("refused"),
    as_before = _("as without resource routing") }
  line(_("Way"), ways[d.way])
  local p = d.policy and policies[d.policy]
  if p then
    line(_("Rule"), p.name .. " (" .. p.id .. ")")
    line(_("List"), lists[p.list].name .. ", " .. model.entry_text(d.source))
    if p.profile then line(_("Profile"), model.by_id(config.profiles)[p.profile].name) end
    if p.mode == "zapret_proxy" then line(_("Reserve"), _("through the proxy")) elseif p.mode == "zapret" or p.mode == "proxy" then line(_("Reserve"), _("none, the connection is refused")) end
  end
  line(_("Decided"), d.layer == "router" and _("on the router, before TPROXY") or d.layer == "engine" and _("in the engine, after its blocking rules") or _("by nobody"))
  if d.guarded then line(_("Protected"), string.format(_("the name is unknown and may belong to the rule %s"), policies[d.guarded].name)) end
  for _i, id in ipairs(d.excluded) do line(_("Excluded from"), policies[id].name) end
  for _i, id in ipairs(d.unsure) do if id ~= d.guarded then line(_("Cannot be told"), policies[id].name) end end
  line(_("This is"), _("a forecast from the settings, not an observation"))
  return table.concat(out, "\n")
end

return M
