-- Taking over ports and access from a single-file profile. The rule under test: a
-- setting is either carried over in full or the move is refused. A password that
-- disappears silently would leave the proxy open to the LAN.

local carry = require "tproxy_manager.carry_listeners"
local share = os.getenv("TPM_STAGE_SHARE") or "/usr/share/tproxy-manager"

local passed, failed = 0, 0
local function check(name, got, want)
  if got == want then passed = passed + 1; print("  PASS " .. name)
  else failed = failed + 1; print(("  FAIL %s <- got '%s', want '%s'"):format(name, tostring(got), tostring(want))) end
end
local function read(path) local fh = assert(io.open(path, "rb")); local s = fh:read("*a"); fh:close(); return s end

local yaml_role = read(share .. "/config-defaults/mihomo/02-inbounds.yaml")
local json_role = read(share .. "/config-defaults/sing-box/02-inbounds.json")
local URL = "socks5h://127.0.0.1:17890"

print("== MIHOMO: every spelling of an access setting is carried over ==")
local function carried(text, ...)
  local out, why = carry.mihomo(text, yaml_role, URL)
  if not out then return "refused: " .. why end
  for _, needle in ipairs({ ... }) do if not out:find(needle, 1, true) then return "lost " .. needle end end
  return "carried"
end
-- An unrelated key comes last: a line that is not recognised would otherwise be kept
-- as a part of the setting above it.
local base = "mixed-port: 17890\nallow-lan: true\nmode: rule\n"
check("plain", carried(base .. 'authentication:\n  - "user:pass"\n', "user:pass", "allow-lan: true"), "carried")
check("double-quoted key", carried(base .. '"authentication":\n  - "user:pass"\n', "user:pass", "allow-lan: true"), "carried")
check("single-quoted key", carried(base .. "'authentication':\n  - 'user:pass'\n", "user:pass"), "carried")
check("space before the colon", carried(base .. 'authentication : ["user:pass"]\n', "user:pass"), "carried")
check("inline list", carried(base .. 'authentication: ["user:pass"]\n', "user:pass"), "carried")
check("list closed in the first column", carried(base .. 'authentication: [\n  "user:pass"\n]\nmode: rule\n', "user:pass"), "carried")
check("list without indent", carried(base .. "authentication:\n- user:pass\n", "user:pass"), "carried")
check("comments and blank lines inside", carried(base .. "authentication:\n\n# one\n  # two\n  - user:pass\n", "user:pass"), "carried")
check("Windows line ends", carried((base .. '"authentication":\n  - user:pass\n'):gsub("\n", "\r\n"), "user:pass"), "carried")
check("byte order mark", carried("\239\187\191authentication: [user:pass]\n" .. base, "user:pass"), "carried")
check("document start", carried("---\n" .. base .. '"authentication": [user:pass]\n', "user:pass"), "carried")
check("every access key", carried(base .. '"bind-address": 192.168.1.1\n"skip-auth-prefixes": [127.0.0.0/8]\n"lan-allowed-ips": [192.168.1.0/24]\n"lan-disallowed-ips": [192.168.1.9/32]\n',
  "192.168.1.1", "skip-auth", "lan-allowed", "lan-disallowed"), "carried")
check("keys of other sections do not matter", carried(base .. "proxies:\n  - {name: a, type: direct}\n.anchor: &a {x: 1}\nимя: 1\n", "allow-lan: true"), "carried")

print("== MIHOMO: what is not understood stops the move ==")
local function refused(text) return (carried(text):match("^refused") or carried(text)) end
for name, text in pairs({
  ["escaped key"] = base .. '"authentic\\u0061tion": [user:pass]\n',
  ["explicit key"] = base .. "? authentication\n: [user:pass]\n",
  ["tagged key"] = base .. "!!str authentication: [user:pass]\n",
  ["anchored key"] = base .. "&a authentication: [user:pass]\n",
  ["merge key"] = base .. "<<: *access\n",
  ["whole file in braces"] = '{ "mixed-port": 17890, "allow-lan": true, "authentication": ["user:pass"] }\n',
  ["whole file indented"] = "  mixed-port: 17890\n  allow-lan: true\n  authentication: [user:pass]\n",
  ["document marker with content"] = "--- {allow-lan: true}\n",
  ["second document"] = base .. "---\nauthentication: [user:pass]\n",
  ["bare CR line ends"] = base .. "mode: rule\rauthentication: [user:pass]\n",
  ["Unicode line separator"] = base .. "mode: rule\226\128\168authentication: [user:pass]\n",
  ["UTF-16"] = "\255\254a\0l\0",
  ["keys inside braces without indent"] = "x: {\nallow-lan: true\n}\n" .. base,
  ["keys inside anchored braces without indent"] = "x: &a {\nallow-lan: true\n}\n" .. base,
  ["listeners in one line"] = base .. "listeners: [{name: a, type: socks, port: 1}]\n",
  ["listener without a readable type"] = base .. "listeners:\n  - name: a\n    type:\n      socks\n",
  ["listener built from an anchor"] = base .. "listeners:\n  - <<: *a\n    type: socks\n",
}) do check(name, refused(text), "refused") end

print("== MIHOMO: listeners ==")
local out, notes = carry.mihomo([[
"listeners":
  - "name": own
    "type": "tproxy"
    port: 61219
  -
    name: guests
    type: socks # not tproxy
    port: 17892
  - {"name": "ruled", "type": "mixed", "port": 17893, "proxy": "group"}
tun: {enable: true}
mixed-port: 0
]], yaml_role, URL)
local function has(text) return out:find(text, 1, true) ~= nil end
check("quoted fields are understood", has("guests") and not has("own") and not has("ruled"), true)
check("what stays behind is named", table.concat(notes, " "), "ruled tun")
check("a zero port is no port", select(2, out:gsub("mixed%-port", "")), 0)

print("== SING-BOX: removed fields ==")
local jsonc = require "luci.jsonc"
local function singbox(text)
  local json, extra = carry.singbox(text, json_role, URL)
  if not json then return nil, extra end
  return jsonc.parse(json), extra
end
local cfg, extra = singbox([[{ "inbounds": [
  { "type": "mixed", "listen_port": 17890, "users": [ { "username": "u", "password": "p" } ],
    "sniff": true, "sniff_override_destination": true, "sniff_timeout": "1s",
    "domain_strategy": "prefer_ipv4", "udp_disable_domain_unmapping": true },
  { "type": "socks", "tag": "plain", "listen_port": 17891, "Sniff": true, "domain_strategy": "" },
  { "type": "tun", "tag": "tun", "inet4_address": "172.19.0.1/30", "inet6_address": [ "fdfe::1/126" ],
    "inet4_route_address": [ "10.0.0.0/8" ], "gso": true } ] }]])
local left = {}
for _, inbound in ipairs(cfg.inbounds) do
  for key in pairs(inbound) do
    if key:lower():match("^sniff") or key == "domain_strategy" or key:match("^udp_dis") or key:match("^inet") or key == "gso" then left[#left + 1] = key end
  end
end
check("none is left", table.concat(left, " "), "")
check("the password stays", cfg.inbounds[1].users[1].password, "p")
local rules = {}
for _, rule in ipairs(cfg.route.rules) do
  rules[#rules + 1] = rule.action .. ":" .. tostring(rule.strategy or rule.timeout or rule.udp_disable_domain_unmapping) .. ":" .. (rule.inbound and rule.inbound[1] or "*")
end
check("rule actions replace them", table.concat(rules, " "),
  "resolve:prefer_ipv4:inbound-1 sniff:1s:inbound-1 route-options:true:inbound-1 sniff:nil:*")
check("TUN addresses are merged", table.concat(cfg.inbounds[3].address, " ") .. " " .. cfg.inbounds[3].route_address[1],
  "172.19.0.1/30 fdfe::1/126 10.0.0.0/8")
check("a field without a replacement is named", table.concat(extra, " "), "sniff_override_destination (inbound-1)")
check("a profile that is not JSON stops the move", (singbox("{ broken")) == nil, true)
check("so does an inbound without a type", (singbox('{"inbounds":[{"Type":"mixed"}]}')) == nil, true)
check("an empty profile does not", (singbox("")) ~= nil, true)

print(("\n%d passed, %d failed"):format(passed, failed))
os.exit(failed == 0 and 0 or 1)
