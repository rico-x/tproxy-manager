-- lua activate.lua <engine>: the same call the "Activate" button makes.
local uci = require("luci.model.uci").cursor()
local ok, why = require("tproxy_manager.engines").activate(uci, "tproxy-manager", arg[1])
if not ok then io.stderr:write(tostring(why), "\n"); os.exit(1) end
