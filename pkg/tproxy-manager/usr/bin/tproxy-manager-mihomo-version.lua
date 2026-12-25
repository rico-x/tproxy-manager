#!/usr/bin/lua

local core = require "tproxy_manager.core_version"

local function arch_name(arch)
  arch = tostring(arch or ""):lower()
  local map = {
    x86_64 = "amd64",
    amd64 = "amd64",
    i386 = "386",
    i686 = "386",
    aarch64 = "arm64",
    arm64 = "arm64",
    armv7l = "armv7",
    armv6l = "armv6",
    mips = "mips",
    mipsel = "mipsle",
    mips64 = "mips64",
    mips64el = "mips64le",
    riscv64 = "riscv64"
  }
  return map[arch] or arch
end

local cfg = {
  name = "mihomo",
  binary = "mihomo",
  env_bin = "MIHOMO_BIN",
  bin_paths = { "/usr/bin/mihomo", "/usr/sbin/mihomo" },
  version_args = { "-v" },
  api_url = "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=20",
  -- Inside a root-only directory, not directly in world-writable /tmp: the
  -- cache supplies the download URL that install() hands to curl.
  cache_dir = "/tmp/tproxy-manager-mihomo-cache",
  cache_file = "/tmp/tproxy-manager-mihomo-cache/releases.json",
  legacy_cache_file = "/tmp/tproxy-manager-mihomo-releases.json",
  backup_dir = "/tmp/tproxy-manager-mihomo-backup",
  backup_file = "/tmp/tproxy-manager-mihomo-backup/mihomo.previous",
  backup_meta = "/tmp/tproxy-manager-mihomo-backup/mihomo.previous.version",
  engine = { id = "mihomo", label = "Mihomo", service = "/etc/init.d/tproxy-manager-mihomo" },
  -- The same choice as in the init script: the directory of fragments, else one file.
  check = [[
    . /usr/share/tproxy-manager/engines.conf
    dir="$(uci -q get tproxy-manager.main.mihomo_profile_config_dir)"; dir="${dir:-$ENGINE_mihomo_config_dir}"
    [ ! -d "$dir" ] || exec /usr/libexec/tproxy-manager/assemble-config mihomo --check
    file="$(uci -q get tproxy-manager.main.mihomo_profile_assembled_file)"; file="${file:-$ENGINE_mihomo_assembled_file}"
    SAFE_PATHS="${file%/*}" exec /usr/bin/mihomo -d "${file%/*}" -t -f "$file"
  ]],
  asset_name = function(tag, arch)
    tag = tostring(tag or "")
    local a = arch_name(arch)
    if tag == "" then return "mihomo-linux-" .. a .. ".gz" end
    return "mihomo-linux-" .. a .. "-" .. tag .. ".gz"
  end
}

core.dispatch(cfg, arg)
