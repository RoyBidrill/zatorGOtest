function DLOG() end
function DLOG_ERR() end

dofile("locked.lua")

local function eq(name, got, want)
  if got ~= want then
    error(name .. ": got " .. tostring(got) .. ", want " .. tostring(want))
  end
end

locked_load_lines_for_tests({
  "domain.com\ttls\t5",
  "sub.domain.com\ttls\t9",
  "off.example\ttls\t0",
  "3\ttls\t22",
  "x.com\tudp\t12",
  "off.quic\tudp\t0",
  "5\tudp\t26",
})

eq("parent", locked_strategy_for_host("a.domain.com", "tls", "default"), 5)
eq("closer", locked_strategy_for_host("sub.domain.com", "tls", "default"), 9)
eq("deeper", locked_strategy_for_host("x.sub.domain.com", "tls", "default"), 9)
eq("zero", locked_strategy_for_host("a.off.example", "tls", "default"), 0)
eq("stranger", locked_strategy_for_host("notdomain.com", "tls", "default"), nil)
eq("ipv4", locked_strategy_for_host("1.2.3.4", "tls", "default"), nil)
eq("udp_exact", locked_strategy_for_host("x.com", "udp", "default"), 12)
eq("udp_sub", locked_strategy_for_host("api.x.com", "udp", "default"), 12)
eq("udp_zero", locked_strategy_for_host("a.off.quic", "udp", "default"), 0)
eq("udp_profile", locked_strategy_for_profile("5", "udp", "default"), 26)
print("ok")
