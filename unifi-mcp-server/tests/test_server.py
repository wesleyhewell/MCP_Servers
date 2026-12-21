"""Offline tests for unifi_server.py: mocks every HTTP call; never touches a real console."""
import asyncio
import os
import re
import sys

os.environ.update({"UNIFI_HOST": "https://mock.local", "UNIFI_API_KEY": "MOCKKEY"})
sys.path.insert(0, "/src")
import httpx  # noqa: E402
import unifi_server as s  # noqa: E402

MARK = "LEAKMARKER"
SITE = "site-uuid-1"
failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))
    if not cond:
        failures.append(name)


def resp(status, body):
    if isinstance(body, str):
        return httpx.Response(status, text=body)
    return httpx.Response(status, json=body)


def page(items):
    return {"offset": 0, "limit": 200, "count": len(items), "totalCount": len(items), "data": items}


# ---- Mock console --------------------------------------------------------
STATE = {}


def default_state():
    return {
        "sites": [{"id": SITE, "name": "Default", "internalReference": "default"},
                  {"id": "site-uuid-2", "name": "Branch", "internalReference": "branch"}],
        "devices": [
            {"id": "d1", "name": "GW", "model": "UDM", "state": "ONLINE", "x_secret": MARK},
            {"id": "d2", "name": "AP-down", "model": "U7", "state": "OFFLINE"},
            {"id": "d3", "name": "AP-upd", "model": "U6", "state": "UPDATING"},
        ],
        "networks": [
            {"id": "n-def", "name": "Default", "vlanId": 1, "default": True, "enabled": True},
            {"id": "n-guest", "name": "Guest", "vlanId": 20, "default": False, "enabled": True},
        ],
        "wifi": [
            {"id": "w1", "name": "Guest Native", "enabled": True, "network": {"type": "NATIVE"},
             "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL", "passphrase": MARK}, "clientIsolationEnabled": True},
            {"id": "w2", "name": "Guest VLAN", "enabled": True, "network": {"type": "SPECIFIC", "networkId": "n-guest"},
             "securityConfiguration": {"type": "WPA2_WPA3_PERSONAL", "passphrase": MARK}, "clientIsolationEnabled": True},
        ],
        "zones": [{"id": z.lower(), "name": z} for z in ["Internal", "External", "Gateway", "Vpn", "IoT", "Servers", "Lab", "Mgmt"]],
        "policies": [
            {"id": "p1", "name": "Return", "enabled": True, "action": {"type": "ALLOW"}, "source": {"zoneId": "external"},
             "connectionStateFilter": ["RELATED", "ESTABLISHED"], "metadata": {"origin": "DERIVED"}},
            {"id": "p2", "name": "PF derived", "enabled": True, "action": {"type": "ALLOW"}, "source": {"zoneId": "external"},
             "metadata": {"origin": "DERIVED"}},
            {"id": "p3", "name": "Builtin", "enabled": True, "action": {"type": "ALLOW"}, "source": {"zoneId": "external"},
             "metadata": {"origin": "SYSTEM_DEFINED"}},
            {"id": "p4", "name": "Custom block", "enabled": False, "action": {"type": "BLOCK"}, "source": {"zoneId": "internal"},
             "metadata": {"origin": "USER_DEFINED"}, "x_token": MARK},
        ],
        "forwards": [
            {"name": "leftover-group", "enabled": True, "src_limiting_enabled": False, "src_firewall_group_id": "g1", "dst_port": "443", "fwd": "10.0.0.2", "fwd_port": "443", "x_passwd": MARK},
            {"name": "limited", "enabled": True, "src_limiting_enabled": True, "src_firewall_group_id": "g2", "dst_port": "22"},
            {"name": "old-style-src", "enabled": True, "src": "203.0.113.5", "dst_port": "8080"},
        ],
        "settings": [
            {"key": "ips", "ips_mode": "weird_mode", "x_api_key": MARK},
            {"key": "mgmt", "x_ssh_enabled": True, "x_ssh_auth_password_enabled": True, "x_ssh_password": MARK, "x_ssh_username": "admin"},
            {"key": "super_mgmt", "x_hash": MARK, "autobackup_enabled": True},
        ],
        "fail": {},  # path suffix -> (status, body)
        "requests": [],
    }


def route(path, params):
    STATE["requests"].append(path)
    for suffix, (status, body) in STATE["fail"].items():
        if path.endswith(suffix):
            return resp(status, body)
    m = re.match(r"^/v1/sites/[^/]+/(.*)$", path)
    if path == "/v1/info":
        return resp(200, {"applicationVersion": "11.1.61", "x_auth_key": MARK})
    if path == "/v1/sites":
        return resp(200, page(STATE["sites"]))
    if m:
        rest = m.group(1)
        if rest == "devices":
            return resp(200, page(STATE["devices"]))
        if re.match(r"devices/[^/]+/statistics/latest", rest):
            return resp(200, {"cpuUtilizationPct": 10, "memoryUtilizationPct": 20, "uplink": {"psk": MARK}})
        if rest.startswith("devices/"):
            return resp(200, STATE["devices"][0])
        if rest == "clients":
            return resp(200, page([{"type": "WIRED", "name": "pc", "x_password": MARK}]))
        if rest == "networks":
            return resp(200, page(STATE["networks"]))
        if rest.startswith("networks/"):
            return resp(200, STATE["networks"][1])
        if rest == "wifi/broadcasts":
            return resp(200, page(STATE["wifi"]))
        if rest.startswith("wifi/broadcasts/"):
            wid = rest.split("/")[-1]
            return resp(200, next(w for w in STATE["wifi"] if w["id"] == wid))
        if rest == "firewall/zones":
            return resp(200, page(STATE["zones"]))
        if rest == "firewall/policies":
            return resp(200, page(STATE["policies"]))
        if rest in ("acl-rules", "vpn/servers", "vpn/site-to-site-tunnels"):
            return resp(200, page([{"name": "x", "sharedKey": MARK, "x_private_key": MARK}]))
        if rest == "wans":
            return resp(200, page([{"id": "wan1", "name": "Internet 1"}]))
        if rest == "dns/policies":
            return resp(200, page([{"name": "dns", "secret": MARK}]))
    if path.endswith("/rest/portforward"):
        return resp(200, {"meta": {"rc": "ok"}, "data": STATE["forwards"]})
    if path.endswith("/rest/setting"):
        return resp(200, {"meta": {"rc": "ok"}, "data": STATE["settings"]})
    if path.endswith("/rest/networkconf"):
        return resp(200, {"meta": {"rc": "ok"}, "data": [{"_id": "wan1", "name": "Internet 1", "purpose": "wan", "x_wan_password": MARK}]})
    if path.endswith("/trafficroutes"):
        return resp(200, [])
    if path.endswith("/stat/health"):
        return resp(200, {"meta": {"rc": "ok"}, "data": [{"subsystem": "wan", "x_passphrase": MARK}]})
    return resp(404, {"message": "not found"})


async def fake_http_get(url, path, params=None):
    s._check_config()
    return route(path, params)


s._http_get = fake_http_get


def run(coro):
    return asyncio.run(coro)


def reset():
    STATE.clear()
    STATE.update(default_state())
    s.UNIFI_SITE_NAME = ""
    s.UNIFI_SITE_ID = ""


# ---- Standards #1: raw path guard ----------------------------------------
reset()
blocked_v1 = [
    f"/v1/sites/{SITE}/hotspot/%76ouchers", "/v1/%2e%2e/%2e%2e/api/self", "/v1/sites\\x", "/v1//sites",
    "/v1/info#frag", "/v1/info?x=1", "/v1/../api", "https://evil/v1/info", "/api/self", "/v1/sites/x/hotspot/VOUCHERS",
    "/v1/info x",
]
for p in blocked_v1:
    out = run(s.api_get(path=p))
    check(f"api_get refuses {p!r}", out.startswith("❌"), out)
blocked_classic = [
    "/api/s/default/rest/%61ccount", "/api/s/default/cmd", "/api/s/default/cmd/devmgr", "/api/s/default/rest/account",
    "/api/s/default/stat/admin", "/api/s/default/upd", "/api/s/%2e%2e/x", "/api/self", "/api/s/default//rest/x",
]
for p in blocked_classic:
    out = run(s.api_get_classic(path=p))
    check(f"api_get_classic refuses {p!r}", out.startswith("❌"), out)
for p in [f"/v1/sites/{SITE}/dns/policies", "/v1/info"]:
    check(f"api_get allows {p}", run(s.api_get(path=p)).startswith("✅"))
for p in ["/api/s/default/stat/health", "/api/self/sites"]:
    out = run(s.api_get_classic(path=p))
    check(f"api_get_classic allows {p}", not out.startswith("❌ Error: path") and "blocked" not in out and "invalid" not in out, out)
check("api_get with query works", run(s.api_get(path="/v1/sites", query="limit=1")).startswith("✅"))

# ---- Standards #2: error bodies redacted ---------------------------------
reset()
STATE["fail"]["/v1/info"] = (500, {"statusName": "ERR", "message": "boom", "passphrase": MARK})
out = run(s.get_controller_info())
check("500 error keeps message", "boom" in out, out)
check("500 error hides secret body fields", MARK not in out, out)
STATE["fail"]["/v1/info"] = (500, f"<html>{MARK}</html>")
out = run(s.get_controller_info())
check("non-JSON error body omitted", MARK not in out and "omitted" in out, out)
reset()
STATE["fail"]["/rest/portforward"] = (200, {"meta": {"rc": "error", "msg": "api.err.Invalid"}, "x_password": MARK})
out = run(s.get_port_forwards())
check("classic rc error message shown", "api.err.Invalid" in out, out)

# ---- Spec #2: only 404 becomes a warning ---------------------------------
reset()
STATE["fail"]["/firewall/zones"] = (404, {"message": "nope"})
out = run(s.get_firewall_config())
check("404 zones -> warning, tool still works", "Zones unavailable" in out and "Firewall policies" in out, out)
reset()
STATE["fail"]["/devices"] = (401, {})
out = run(s.security_audit())
check("401 on devices -> audit errors loudly", out.startswith("❌") and "401" in out, out)
reset()
STATE["fail"]["/devices"] = (404, {})
out = run(s.security_audit())
check("404 on devices -> Coverage finding", "Firmware and offline-device checks skipped" in out, out)

# ---- Main audit run -------------------------------------------------------
reset()
audit = run(s.security_audit())
print("\n--- audit output ---\n" + audit + "\n--------------------")
check("Spec#1 guest SSID on native/default network flagged", "Guest SSID 'Guest Native' is on the default network" in audit, audit)
check("Spec#1 guest SSID on VLAN 20 not flagged", "'Guest VLAN' is on the default network" not in audit)
check("Spec#3 forward with limiting off + leftover group = open (MEDIUM)", "'leftover-group' exposes WAN port 443 → 10.0.0.2:443 to any source" in audit, audit)
check("Spec#3 forward limited by group = LOW", "'limited' exposes WAN port 22 (source-limited)" in audit)
check("Spec#3 old-style src limit = LOW", "'old-style-src' exposes WAN port 8080 (source-limited)" in audit)
check("Spec#6 DERIVED allow from External flagged HIGH", "[HIGH] Firewall: Policy 'PF derived'" in audit and "UniFi generated" in audit, audit)
check("Spec#6 reply-only DERIVED skipped", "'Return'" not in audit)
check("Spec#6 SYSTEM_DEFINED skipped", "'Builtin'" not in audit)
check("Spec#7 no guest/DMZ zone INFO fires with 8 zones", "No guest/hotspot/DMZ zones" in audit, audit)
check("Spec#8 OFFLINE device flagged", "AP-down is OFFLINE" in audit)
check("Spec#8 UPDATING device not flagged as offline", "AP-upd" not in audit)
check("Spec#9 unknown IPS mode INFO", "Could not determine the IDS/IPS mode ('weird_mode')" in audit, audit)
check("SSH password MEDIUM", "[MEDIUM] SSH" in audit)
check("disabled custom policy LOW", "custom firewall policy(ies) are disabled: Custom block" in audit)

health = run(s.network_health_summary())
check("Spec#8 health lists OFFLINE under Offline", "⚠️ Offline:" in health and "AP-down" in health, health)
check("Spec#8 health puts UPDATING separately", "Not online yet" in health and "AP-upd (UPDATING)" in health, health)

# ---- Spec #5: coverage message names what was skipped --------------------
reset()
STATE["fail"]["/rest/setting"] = (404, {})
out = run(s.security_audit())
check("Spec#5 only settings failed -> IDS/IPS and SSH skipped", "IDS/IPS and SSH checks skipped" in out and "Port forward, IDS/IPS and SSH" not in out, out)
check("Spec#5 port forwards still checked", "'leftover-group'" in out)
reset()
STATE["fail"]["/rest/portforward"] = (403, {})
STATE["fail"]["/rest/setting"] = (403, {})
out = run(s.security_audit())
check("Spec#5 both rejected -> one combined message", out.count("Coverage") == 1 and "Port forward, IDS/IPS and SSH checks skipped" in out, out)

# ---- Judgement: classic site lookup failure is a Coverage finding --------
reset()
STATE["sites"] = [{"id": "other", "internalReference": "x"}]
out = run(s.security_audit(site_id=SITE))
check("classic site lookup failure -> Coverage, audit still returns", "could not resolve the classic site name" in out and not out.startswith("❌"), out)

# ---- Spec #4: classic site short name ------------------------------------
reset()
s.UNIFI_SITE_NAME = "pinned"
check("UNIFI_SITE_NAME used when no site_id", run(s._site_ref()).short_name == "pinned")
check("passed site_id beats UNIFI_SITE_NAME", run(s._site_ref("site-uuid-2")).short_name == "branch")
check("short name accepted as site_id", run(s._site_ref("branch")).uuid == "site-uuid-2")
s.UNIFI_SITE_NAME = ""
try:
    run(s._site_ref("bogus"))
    check("unknown site_id raises", False, "no error")
except s.UniFiError as e:
    check("unknown site_id raises", "not found" in str(e), str(e))
out = run(s.get_port_forwards(site_id="bogus"))
check("unknown site_id -> tool error", out.startswith("❌") and "not found" in out, out)

# ---- Pagination cap note ---------------------------------------------------
reset()
old_max, old_page = s.MAX_ITEMS, s.PAGE_SIZE
s.MAX_ITEMS, s.PAGE_SIZE = 2, 1
many = [{"id": f"c{i}", "type": "WIRED", "name": f"c{i}"} for i in range(5)]


def paged_clients(path, params):
    off = params["offset"]
    return resp(200, {"offset": off, "limit": 1, "count": 1, "totalCount": 5, "data": many[off:off + 1]})


orig_route = route
s._http_get = lambda url, path, params=None: asyncio.sleep(0, result=paged_clients(path, params) if path.endswith("/clients") else orig_route(path, params))
out = run(s.list_clients())
check("MAX_ITEMS cap is reported", "Only the first 2 items were read" in out, out)
s.MAX_ITEMS, s.PAGE_SIZE = old_max, old_page
s._http_get = fake_http_get

# ---- Leak test: every tool, marker must never appear ------------------------
reset()
calls = [
    s.get_controller_info(), s.list_sites(), s.list_devices(), s.get_device_details(device_id="d1"), s.get_device_stats(device_id="d1"),
    s.list_clients(), s.list_networks(), s.list_wifi(), s.get_firewall_config(), s.get_wan_vpn_config(), s.network_health_summary(),
    s.security_audit(), s.get_wifi_isolation(), s.get_port_forwards(), s.get_threat_management(), s.get_management_settings(),
    s.get_wan_routing(), s.api_get_classic(path="/api/s/default/stat/health"), s.api_get(path=f"/v1/sites/{SITE}/dns/policies"),
]


async def all_tools():
    return await asyncio.gather(*calls)


outs = run(all_tools())
names = ["get_controller_info", "list_sites", "list_devices", "get_device_details", "get_device_stats", "list_clients", "list_networks",
         "list_wifi", "get_firewall_config", "get_wan_vpn_config", "network_health_summary", "security_audit", "get_wifi_isolation",
         "get_port_forwards", "get_threat_management", "get_management_settings", "get_wan_routing", "api_get_classic", "api_get"]
for n, o in zip(names, outs):
    check(f"leak test {n}", MARK not in o and not o.startswith("❌"), o[:300])

# ---- Read-only: only GET in the module -----------------------------------
src = open("/src/unifi_server.py").read()
check("no non-GET HTTP calls", not re.search(r"\.(post|put|patch|delete|request|stream)\(", src))
check("one-line tool docstrings", all("\n" not in t.description for t in asyncio.run(s.mcp.list_tools())))

print(f"\n{len(failures)} failure(s)")
sys.exit(1 if failures else 0)
