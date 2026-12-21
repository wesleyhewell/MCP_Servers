#!/usr/bin/env python3
"""
Simple UniFi MCP Server - Read-only access to the UniFi Network Integration API (plus classic API reads) for monitoring and security recommendations.
"""
import os
import re
import sys
import json
import asyncio
import logging
from collections import namedtuple
from datetime import datetime, timezone
from urllib.parse import parse_qsl, unquote
import httpx
from mcp.server.fastmcp import FastMCP

# Configure logging to stderr
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr
)
logger = logging.getLogger("unifi-server")
logging.getLogger("httpx").setLevel(logging.WARNING)

# Initialize MCP server - NO PROMPT PARAMETER!
mcp = FastMCP("unifi")

# Configuration
def _env(name, default=""):
    value = os.environ.get(name, default)
    # Docker MCP gateway sets unset secrets to the literal "<UNKNOWN>"
    return default if value.strip() in ("<UNKNOWN>", "") else value


UNIFI_HOST = _env("UNIFI_HOST").strip()
UNIFI_API_KEY = _env("UNIFI_API_KEY").strip()
UNIFI_SITE_ID = _env("UNIFI_SITE_ID").strip()
UNIFI_API_PREFIX = _env("UNIFI_API_PREFIX", "/proxy/network/integration").strip()
UNIFI_VERIFY_SSL = _env("UNIFI_VERIFY_SSL", "false").strip().lower() in ("1", "true", "yes")
UNIFI_CLASSIC_PREFIX = _env("UNIFI_CLASSIC_PREFIX", "/proxy/network").strip()
UNIFI_SITE_NAME = _env("UNIFI_SITE_NAME").strip()
REQUEST_TIMEOUT = 15
PAGE_SIZE = 200
MAX_ITEMS = 5000
MAX_OUTPUT_CHARS = 12000
MAX_ERROR_DETAIL_CHARS = 200

# Device states that count as "offline" in both network_health_summary and security_audit
DOWN_STATES = {"OFFLINE", "CONNECTION_INTERRUPTED", "ISOLATED"}
# Firewall zone names that mean "the internet"
EXTERNAL_ZONES = {"external", "internet", "wan"}
# Values of a port forward's src field that mean "any source"
ANY_SOURCE = {"any", "", "0.0.0.0/0"}
# Known classic IPS modes and what they mean
IPS_MODES = {
    "disabled": "OFF — no intrusion detection or prevention",
    "ids": "Detect only (alerts, does not block)",
    "ips": "Detect and block",
    "ipsinline": "Detect and block (inline)",
}


# === UTILITY FUNCTIONS ===

class UniFiError(Exception):
    """Friendly error raised for UniFi API problems; status is the HTTP status code when there is one."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class ItemList(list):
    """A list of API items that remembers whether paging stopped at MAX_ITEMS."""
    truncated = False


SiteRef = namedtuple("SiteRef", "uuid short_name")


def _host():
    host = UNIFI_HOST.rstrip("/")
    if host and not host.startswith("http"):
        host = "https://" + host
    return host


def _prefix(value):
    return "/" + value.strip("/") if value.strip("/") else ""


# Keys whose values are never shown (WiFi passphrases, RADIUS secrets, passwords, tokens)
SECRET_KEY_PATTERN = re.compile(
    r"(pass$|passphrase|password|passwd|secret|psk|shared.?key|token|private.?key|mgmt_key|iapp_key|authkey|api.?key|x_ssh_keys$|x_key$|hash$|shadow|credential)",
    re.IGNORECASE,
)


# UniFi marks hidden/secret classic-API fields with an "x_" prefix; hide them all except these known-safe ones
SAFE_X_KEYS = {"x_mesh_essid", "x_element_essid"}

# Endpoints the raw-read tools refuse: guest voucher codes, RADIUS/hotspot user accounts, admins, backups, commands
BLOCKED_PATH_PATTERN = re.compile(
    r"(voucher|hotspotop|/rest/account|admin|backup|/cmd(/|$)|/upd(/|$)|/set(/|$))",
    re.IGNORECASE,
)
# Characters never allowed in a raw path: encoding, backslash, fragment, query, whitespace
FORBIDDEN_PATH_CHARS = re.compile(r"[%\\#?\s]")


def _is_secret_key(key):
    k = key.lower()
    return (k.startswith("x_") and k not in SAFE_X_KEYS) or bool(SECRET_KEY_PATTERN.search(k))


def _redact(obj):
    if isinstance(obj, dict):
        clean = {}
        for k, v in obj.items():
            if isinstance(v, bool) or v in (None, "", [], {}):
                clean[k] = v
            elif _is_secret_key(str(k)):
                clean[k] = f"<redacted: {len(v)} item(s)>" if isinstance(v, list) else "<redacted>"
            else:
                clean[k] = _redact(v)
        return clean
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def _check_config():
    if not UNIFI_HOST:
        raise UniFiError("UNIFI_HOST is not set (e.g. https://192.168.1.1)")
    if not UNIFI_API_KEY:
        raise UniFiError("UNIFI_API_KEY is not set")


def _error_detail(response):
    """Short, redacted description of an error response; raw body text is never passed through."""
    try:
        body = _redact(response.json())
    except ValueError:
        return "(non-JSON response body omitted)"
    if not isinstance(body, dict):
        return "(no error details)"
    meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
    parts = [str(body[k]) for k in ("statusName", "code", "message") if body.get(k)]
    if meta.get("msg"):
        parts.append(str(meta["msg"]))
    return (": ".join(parts) or "(no error details)")[:MAX_ERROR_DETAIL_CHARS]


async def _http_get(url, path, params=None):
    """The only function that sends requests to the console. It only ever sends GET."""
    _check_config()
    headers = {"X-API-KEY": UNIFI_API_KEY, "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(verify=UNIFI_VERIFY_SSL, timeout=REQUEST_TIMEOUT) as client:
            return await client.get(url, headers=headers, params=params)
    except httpx.ConnectError:
        raise UniFiError(f"Cannot connect to UniFi console at {UNIFI_HOST}. Check the address and that this machine can reach it.")
    except httpx.TimeoutException:
        raise UniFiError(f"Request to {path} timed out after {REQUEST_TIMEOUT}s")


def _json(response, path, hint):
    try:
        return response.json()
    except ValueError:
        raise UniFiError(f"Non-JSON response from {path}. Check UNIFI_HOST and {hint}.")


async def _get(path, params=None):
    response = await _http_get(_host() + _prefix(UNIFI_API_PREFIX) + path, path, params)
    status = response.status_code
    if status == 401:
        raise UniFiError("API key rejected (401). Check UNIFI_API_KEY.", status)
    if status == 403:
        raise UniFiError("Access denied (403). The API key's account may lack permission for this resource.", status)
    if status == 404:
        raise UniFiError(f"Endpoint {path} not found (404). It may need a newer UniFi Network version, or an ID is wrong.", status)
    if status >= 400:
        raise UniFiError(f"API error {status} on {path}: {_error_detail(response)}", status)
    return _json(response, path, "UNIFI_API_PREFIX")


async def _get_all(path, extra_params=None):
    items = ItemList()
    offset = 0
    while True:
        params = {"offset": offset, "limit": PAGE_SIZE}
        if extra_params:
            params.update(extra_params)
        page = await _get(path, params)
        if isinstance(page, list):
            items.extend(page)
            return items
        data = page.get("data", []) if isinstance(page, dict) else []
        items.extend(data)
        total = page.get("totalCount", len(items)) if isinstance(page, dict) else len(items)
        offset += len(data)
        if not data or offset >= total:
            break
        if len(items) >= MAX_ITEMS:
            items.truncated = True
            logger.warning(f"Stopped paging {path} at {len(items)} of {total} items")
            break
    return items


def _more_note(items):
    if getattr(items, "truncated", False):
        return f"\n⚠️ Only the first {len(items)} items were read (limit {MAX_ITEMS}). Results may be incomplete."
    return ""


async def _try_get_all(path):
    """Like _get_all, but an endpoint missing on this Network version (404) becomes a warning instead of an error."""
    try:
        return await _get_all(path), ""
    except UniFiError as e:
        if e.status == 404:
            return ItemList(), str(e)
        raise


async def _resolve_site(site_id=""):
    if site_id.strip():
        return site_id.strip()
    if UNIFI_SITE_ID:
        return UNIFI_SITE_ID
    sites = await _get_all("/v1/sites")
    if not sites:
        raise UniFiError("No sites found for this API key")
    return sites[0].get("id", "")


def _truncate(text):
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + f"\n\n⚠️ Output truncated ({len(text)} chars total). Narrow the request for full detail."
    return text


def _dump(obj):
    return _truncate(json.dumps(_redact(obj), indent=2, default=str))


def _count_by_type(clients):
    counts = {}
    for client in clients:
        kind = str(client.get("type", "UNKNOWN")).upper()
        counts[kind] = counts.get(kind, 0) + 1
    return ", ".join(f"{k}: {v}" for k, v in sorted(counts.items()))


def _device_is_down(device):
    return str(device.get("state", "")).upper() in DOWN_STATES


def _policy_action(policy):
    action = policy.get("action")
    return str(action.get("type", action) if isinstance(action, dict) else action)


def _policy_origin(policy):
    return str((policy.get("metadata") or {}).get("origin", "")).upper()


def _is_custom_policy(policy):
    """True for rules the admin created; false for UniFi's built-in (SYSTEM_DEFINED) and auto-generated (DERIVED) rules."""
    return _policy_origin(policy) not in ("SYSTEM_DEFINED", "DERIVED")


def _is_reply_only(policy):
    states = {str(s).upper() for s in (policy.get("connectionStateFilter") or [])}
    return bool(states) and states <= {"RELATED", "ESTABLISHED"}


def _is_guest_like(name, wifi):
    return "guest" in str(name).lower() or bool(wifi.get("hotspotConfiguration"))


def _wifi_network(wifi, net_by_id):
    """Return (network, on_default_network) for a WiFi broadcast. An SSID with no networkId uses the default network."""
    ref = wifi.get("network") or {}
    network_id = ref.get("networkId") if isinstance(ref, dict) else None
    if not network_id:
        return {}, True
    net = net_by_id.get(network_id) or {}
    if not net:
        return {}, False
    return net, net.get("default") is True or net.get("vlanId") in (None, 0, 1)


async def _wifi_details(site_uuid, wlans):
    """Fetch the detail record (client isolation, hotspot, PMF) for each SSID, falling back to the list entry."""
    sem = asyncio.Semaphore(5)

    async def fetch(wifi):
        async with sem:
            try:
                return await _get(f"/v1/sites/{site_uuid}/wifi/broadcasts/{wifi.get('id')}")
            except UniFiError:
                return wifi

    return await asyncio.gather(*(fetch(w) for w in wlans))


def _sec_type(wifi):
    sec = wifi.get("securityConfiguration") or {}
    if isinstance(sec, dict):
        return str(sec.get("type", "UNKNOWN")).upper()
    return str(sec).upper()


def _fmt_uptime(seconds):
    try:
        s = int(seconds)
    except (TypeError, ValueError):
        return "n/a"
    days, rem = divmod(s, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    return f"{days}d {hours}h {minutes}m"


def _error_result(e):
    logger.error(f"Error: {e}")
    return f"❌ Error: {str(e)}"


def _check_raw_path(path, allowed_prefixes, allowed_exact=()):
    """Validate a path for the raw-read tools. Returns (path, error); error is "" when the path is allowed."""
    p = path.strip()
    if not (p in allowed_exact or any(p.startswith(prefix) for prefix in allowed_prefixes)):
        return p, "path must start with " + " or ".join(allowed_prefixes + tuple(allowed_exact))
    if FORBIDDEN_PATH_CHARS.search(p) or ".." in p or "//" in p:
        return p, "invalid path: no '..', '//', '%', '\\', '#', '?' or spaces. Put query parameters in the query argument."
    if BLOCKED_PATH_PATTERN.search(p) or BLOCKED_PATH_PATTERN.search(unquote(p)):
        return p, "this endpoint is blocked because it holds credentials (vouchers, user accounts, admins, backups) or sends commands."
    return p, ""


# === CLASSIC (LEGACY) API — read-only ===
# Port forwards, IDS/IPS, SSH and WAN load-balancing are not in the Integration API.
# They are read with the same API key (X-API-KEY header). Only GET requests are made.


async def _classic_get(path):
    response = await _http_get(_host() + _prefix(UNIFI_CLASSIC_PREFIX) + path, path)
    status = response.status_code
    if status in (401, 403):
        raise UniFiError(
            "The classic API rejected the API key on this console, so port forward, IDS/IPS, SSH and WAN routing checks are unavailable.",
            status,
        )
    if status == 404:
        raise UniFiError(f"Classic endpoint {path} not found (404) on this UniFi Network version.", status)
    if status >= 400:
        raise UniFiError(f"Classic API error {status} on {path}: {_error_detail(response)}", status)
    body = _json(response, path, "UNIFI_CLASSIC_PREFIX")
    if isinstance(body, dict) and isinstance(body.get("meta"), dict):
        if body["meta"].get("rc") not in (None, "ok"):
            raise UniFiError(f"Classic API error on {path}: {_error_detail(response)}")
        return body.get("data", [])
    return body


async def _site_ref(site_id=""):
    """Resolve a site to its Integration API UUID and its classic short name (internalReference)."""
    wanted = site_id.strip()
    if not wanted and UNIFI_SITE_NAME:
        return SiteRef(await _resolve_site(), UNIFI_SITE_NAME)
    sites = await _get_all("/v1/sites")
    if not sites:
        raise UniFiError("No sites found for this API key")
    wanted = wanted or UNIFI_SITE_ID or sites[0].get("id", "")
    for s in sites:
        if wanted in (s.get("id"), s.get("internalReference")):
            return SiteRef(s.get("id", ""), s.get("internalReference") or "default")
    raise UniFiError(f"Site '{wanted}' not found. Use list_sites to see site IDs.")


async def _classic_settings(short_name):
    data = await _classic_get(f"/api/s/{short_name}/rest/setting")
    return {item.get("key"): item for item in data if isinstance(item, dict)}


async def _try_classic(coro):
    try:
        return await coro, ""
    except UniFiError as e:
        return None, str(e)


def _forward_source(forward):
    """Describe a port forward's source restriction, or return "" when it is open to any source."""
    src = str(forward.get("src") or "").strip()
    group = forward.get("src_firewall_group_id")
    if "src_limiting_enabled" in forward:
        # Newer Network versions: the flag decides. Leftover src/group values are ignored when it is off.
        if not forward.get("src_limiting_enabled"):
            return ""
        if group:
            return "firewall group"
        return src if src.lower() not in ANY_SOURCE else ""
    # Older versions have no flag: src or a group limits the source
    if group:
        return "firewall group"
    return src if src.lower() not in ANY_SOURCE else ""


def _forward_open_to_all(forward):
    return not _forward_source(forward)


def _fmt_forward(forward):
    source = _forward_source(forward) or "any"
    return (
        f"{forward.get('name', 'unnamed')} | enabled={forward.get('enabled')} | {str(forward.get('proto', 'tcp_udp')).upper()} "
        f"WAN:{forward.get('dst_port', '?')} → {forward.get('fwd', '?')}:{forward.get('fwd_port', '?')} | "
        f"interface={forward.get('pfwd_interface', 'wan')} | from={source} | log={forward.get('log', False)}"
    )


# === SECURITY AUDIT CHECKS ===

class Findings:
    """Security audit findings, kept in severity order."""
    SEVERITIES = ("HIGH", "MEDIUM", "LOW", "INFO")
    ICONS = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "ℹ️"}

    def __init__(self):
        self.items = []

    def add(self, severity, area, message):
        if severity not in self.SEVERITIES:
            raise ValueError(f"unknown severity {severity}")
        self.items.append((severity, area, message))

    def counts(self):
        return {s: sum(1 for item in self.items if item[0] == s) for s in self.SEVERITIES}

    def lines(self):
        ordered = sorted(self.items, key=lambda item: self.SEVERITIES.index(item[0]))
        return [f"{self.ICONS[sev]} [{sev}] {area}: {msg}" for sev, area, msg in ordered]


def _audit_devices(devices, findings):
    for device in devices:
        if device.get("firmwareUpdatable"):
            findings.add("MEDIUM", "Firmware", f"{device.get('name')} [{device.get('model')}] has a firmware update available (current {device.get('firmwareVersion')}).")
        if _device_is_down(device):
            findings.add("MEDIUM", "Devices", f"{device.get('name')} is {device.get('state')} — offline devices miss updates and monitoring.")


def _audit_wifi_security(wlans, findings):
    for wifi in wlans:
        sec = _sec_type(wifi)
        name = wifi.get("name", "unnamed")
        if "OPEN" in sec or sec in ("NONE", ""):
            findings.add("HIGH", "WiFi", f"SSID '{name}' is OPEN (no encryption). Use WPA2/WPA3, or isolate it as a guest/hotspot network.")
        elif "WEP" in sec or sec in ("WPA_PERSONAL", "WPA1", "WPA_ENTERPRISE"):
            findings.add("HIGH", "WiFi", f"SSID '{name}' uses legacy security ({sec}). Move to WPA2/WPA3.")
        elif "WPA3" not in sec and "WPA2" in sec:
            findings.add("LOW", "WiFi", f"SSID '{name}' uses {sec}. Consider WPA2/WPA3 transition mode if clients support it.")


def _audit_segmentation(nets, wlans, findings):
    active_nets = [n for n in nets if n.get("enabled", True)]
    vlans = [n for n in active_nets if n.get("vlanId") not in (None, 0, 1)]
    if len(active_nets) <= 1:
        findings.add("MEDIUM", "Segmentation", "Only one network is configured. Consider separate VLANs for IoT, guests and trusted devices.")
    elif not vlans:
        findings.add("MEDIUM", "Segmentation", "No tagged VLANs found beyond the default network. Consider segmenting IoT and guest devices.")
    if len(wlans) > 1:
        targets = set()
        for wifi in wlans:
            ref = wifi.get("network") or {}
            targets.add(ref.get("networkId") if isinstance(ref, dict) else None)
        if len(targets) == 1:
            findings.add("MEDIUM", "Segmentation", "All SSIDs map to the same network. Put guest/IoT SSIDs on separate VLANs.")


def _audit_firewall(zones, policies, findings):
    zone_names = {z.get("id"): str(z.get("name", "")) for z in zones}
    custom = [p for p in policies if _is_custom_policy(p)]
    disabled = [p for p in custom if not p.get("enabled", True)]
    no_log = [p for p in custom if p.get("enabled", True) and not p.get("loggingEnabled")]
    for p in policies:
        # Skip disabled rules, UniFi's built-in rules (adoption, IPv6 neighbor discovery) and reply-only rules
        if not p.get("enabled", True) or _policy_origin(p) == "SYSTEM_DEFINED" or _is_reply_only(p):
            continue
        src = p.get("source") or {}
        src_zone = zone_names.get(src.get("zoneId"), "") if isinstance(src, dict) else ""
        if _policy_action(p).upper() == "ALLOW" and src_zone.lower() in EXTERNAL_ZONES:
            note = " UniFi generated this rule, often from a port forward: ask whether it is still needed." if _policy_origin(p) == "DERIVED" else ""
            findings.add("HIGH", "Firewall", f"Policy '{p.get('name')}' allows traffic from the {src_zone} zone. Confirm this exposure is intended and scoped tightly.{note}")
    if disabled:
        findings.add("LOW", "Firewall", f"{len(disabled)} custom firewall policy(ies) are disabled: " + ", ".join(str(p.get('name')) for p in disabled[:10]))
    if no_log:
        findings.add("INFO", "Firewall", f"{len(no_log)} custom firewall policy(ies) have logging off. Enable logging on block rules you want visibility into.")
    zone_set = {n.lower() for n in zone_names.values()}
    if zones and not zone_set & {"hotspot", "guest", "dmz"}:
        findings.add("INFO", "Firewall", "No guest/hotspot/DMZ zones in use. Consider a separate zone for untrusted devices.")


def _audit_guest_wifi(wifi_details, nets, findings):
    net_by_id = {n.get("id"): n for n in nets}
    for wifi in wifi_details:
        net, on_default = _wifi_network(wifi, net_by_id)
        name = wifi.get("name")
        if not (_is_guest_like(name, wifi) or "guest" in str(net.get("name", "")).lower()):
            continue
        if wifi.get("clientIsolationEnabled") is False:
            findings.add("MEDIUM", "WiFi", f"Guest SSID '{name}' has client isolation OFF, so guest devices can reach each other.")
        if on_default:
            findings.add("MEDIUM", "Segmentation", f"Guest SSID '{name}' is on the default network. Put guests on their own VLAN.")


def _audit_forwards(forwards, findings):
    for forward in forwards:
        if not forward.get("enabled", True):
            continue
        if _forward_open_to_all(forward):
            findings.add("MEDIUM", "Port forwards", f"'{forward.get('name')}' exposes WAN port {forward.get('dst_port')} → {forward.get('fwd')}:{forward.get('fwd_port')} to any source. Restrict the source or use a VPN if possible.")
        else:
            findings.add("LOW", "Port forwards", f"'{forward.get('name')}' exposes WAN port {forward.get('dst_port')} (source-limited). Confirm it is still needed.")


def _audit_settings(settings, findings):
    ips = settings.get("ips") or {}
    mode = str(ips.get("ips_mode", "")).lower()
    if mode == "disabled":
        findings.add("MEDIUM", "IDS/IPS", "Intrusion detection/prevention is OFF. Enable IPS (detect and block) if your gateway's throughput allows.")
    elif mode == "ids":
        findings.add("LOW", "IDS/IPS", "IDS is in detect-only mode. Consider IPS mode so threats are blocked, not just logged.")
    elif mode not in IPS_MODES:
        shown = f"'{ips.get('ips_mode')}'" if mode else "no IPS settings"
        findings.add("INFO", "IDS/IPS", f"Could not determine the IDS/IPS mode ({shown}). Check it in the UniFi UI under Settings > CyberSecure.")
    mgmt = settings.get("mgmt") or {}
    if mgmt.get("x_ssh_enabled"):
        if mgmt.get("x_ssh_auth_password_enabled", True):
            findings.add("MEDIUM", "SSH", "Device SSH is enabled with password login. Disable SSH when not in use, or switch to key-only authentication.")
        else:
            findings.add("INFO", "SSH", "Device SSH is enabled (key-only). Disable it when not actively needed.")


async def _audit_classic(site_id, findings):
    try:
        short_name = (await _site_ref(site_id)).short_name
    except UniFiError as e:
        findings.add("INFO", "Coverage", f"Port forward, IDS/IPS and SSH checks skipped: could not resolve the classic site name ({e}).")
        return
    forwards, forward_err = await _try_classic(_classic_get(f"/api/s/{short_name}/rest/portforward"))
    settings, settings_err = await _try_classic(_classic_settings(short_name))
    if forward_err and forward_err == settings_err:
        findings.add("INFO", "Coverage", f"Port forward, IDS/IPS and SSH checks skipped: {forward_err}")
    else:
        if forward_err:
            findings.add("INFO", "Coverage", f"Port forward check skipped: {forward_err}")
        if settings_err:
            findings.add("INFO", "Coverage", f"IDS/IPS and SSH checks skipped: {settings_err}")
    if forwards is not None:
        _audit_forwards(forwards, findings)
    if settings is not None:
        _audit_settings(settings, findings)


# === MCP TOOLS ===

@mcp.tool()
async def get_controller_info() -> str:
    """Get UniFi Network application version and confirm the API connection works."""
    logger.info("Executing get_controller_info")
    try:
        info = await _get("/v1/info")
        sites = await _get_all("/v1/sites")
        lines = ["✅ Connected to UniFi Network", f"- Host: {UNIFI_HOST}"]
        if isinstance(info, dict):
            for key, value in _redact(info).items():
                lines.append(f"- {key}: {value}")
        lines.append(f"- Sites visible to this key: {len(sites)}")
        lines.append(f"- SSL verification: {'on' if UNIFI_VERIFY_SSL else 'off (self-signed cert assumed)'}")
        return "\n".join(lines)
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def list_sites() -> str:
    """List all UniFi sites with their IDs."""
    logger.info("Executing list_sites")
    try:
        sites = await _get_all("/v1/sites")
        if not sites:
            return "📊 No sites found."
        lines = [f"📊 Sites ({len(sites)}):"]
        for s in sites:
            lines.append(f"- {s.get('name', 'unnamed')} | id: {s.get('id')} | ref: {s.get('internalReference', 'n/a')}")
        return "\n".join(lines) + _more_note(sites)
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def list_devices(site_id: str = "") -> str:
    """List UniFi devices (gateways, switches, APs) with state, model, IP and firmware status."""
    logger.info(f"Executing list_devices site={site_id}")
    try:
        site_uuid = await _resolve_site(site_id)
        devices = await _get_all(f"/v1/sites/{site_uuid}/devices")
        if not devices:
            return "📊 No adopted devices found."
        lines = [f"🌐 Devices ({len(devices)}) on site {site_uuid}:"]
        for device in devices:
            upd = " ⚠️ update available" if device.get("firmwareUpdatable") else ""
            lines.append(
                f"- {device.get('name', 'unnamed')} [{device.get('model', '?')}] state={device.get('state', '?')} "
                f"ip={device.get('ipAddress', '?')} mac={device.get('macAddress', '?')} fw={device.get('firmwareVersion', '?')}{upd} | id: {device.get('id')}"
            )
        return _truncate("\n".join(lines) + _more_note(devices))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_device_details(device_id: str = "", site_id: str = "") -> str:
    """Get full configuration details for one device, including ports and radios."""
    logger.info(f"Executing get_device_details {device_id}")
    if not device_id.strip():
        return "❌ Error: device_id is required (use list_devices to find it)"
    try:
        site_uuid = await _resolve_site(site_id)
        device = await _get(f"/v1/sites/{site_uuid}/devices/{device_id.strip()}")
        return f"🔍 Device details:\n{_dump(device)}"
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_device_stats(device_id: str = "", site_id: str = "") -> str:
    """Get latest live statistics for one device: uptime, CPU, memory, load, uplink throughput."""
    logger.info(f"Executing get_device_stats {device_id}")
    if not device_id.strip():
        return "❌ Error: device_id is required (use list_devices to find it)"
    try:
        site_uuid = await _resolve_site(site_id)
        stats = await _get(f"/v1/sites/{site_uuid}/devices/{device_id.strip()}/statistics/latest")
        lines = [
            "📊 Device statistics:",
            f"- Uptime: {_fmt_uptime(stats.get('uptimeSec'))}",
            f"- CPU: {stats.get('cpuUtilizationPct', 'n/a')}%",
            f"- Memory: {stats.get('memoryUtilizationPct', 'n/a')}%",
            f"- Load avg (1/5/15m): {stats.get('loadAverage1Min', 'n/a')} / {stats.get('loadAverage5Min', 'n/a')} / {stats.get('loadAverage15Min', 'n/a')}",
            f"- Last heartbeat: {stats.get('lastHeartbeatAt', 'n/a')}",
        ]
        uplink = stats.get("uplink")
        if uplink:
            lines.append(f"- Uplink: {json.dumps(_redact(uplink), default=str)}")
        interfaces = stats.get("interfaces")
        if interfaces:
            lines.append(f"\nInterfaces:\n{_dump(interfaces)}")
        return _truncate("\n".join(lines))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def list_clients(site_id: str = "", client_type: str = "") -> str:
    """List connected clients; optional client_type filter: WIRED, WIRELESS, VPN, TELEPORT."""
    logger.info(f"Executing list_clients site={site_id} type={client_type}")
    try:
        site_uuid = await _resolve_site(site_id)
        all_clients = await _get_all(f"/v1/sites/{site_uuid}/clients")
        wanted = client_type.strip().upper()
        clients = [c for c in all_clients if str(c.get("type", "")).upper() == wanted] if wanted else all_clients
        if not clients:
            return "📊 No matching clients connected." + _more_note(all_clients)
        lines = [f"🌐 Clients ({len(clients)}) — {_count_by_type(clients)}"]
        for c in clients:
            access = c.get("access") or {}
            access_type = access.get("type", "") if isinstance(access, dict) else ""
            lines.append(
                f"- {c.get('name') or c.get('hostname') or 'unknown'} | {c.get('type', '?')} | "
                f"ip={c.get('ipAddress', '?')} mac={c.get('macAddress', '?')} "
                f"since={c.get('connectedAt', '?')}{' | access=' + access_type if access_type else ''}"
            )
        return _truncate("\n".join(lines) + _more_note(all_clients))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def list_networks(site_id: str = "") -> str:
    """List configured networks/VLANs with VLAN IDs and management type."""
    logger.info("Executing list_networks")
    try:
        site_uuid = await _resolve_site(site_id)
        nets = await _get_all(f"/v1/sites/{site_uuid}/networks")
        if not nets:
            return "📊 No networks returned."
        lines = [f"🌐 Networks ({len(nets)}):"]
        for n in nets:
            lines.append(
                f"- {n.get('name', 'unnamed')} | vlan={n.get('vlanId', 'n/a')} | enabled={n.get('enabled')} | "
                f"management={n.get('management', '?')} | default={n.get('default', False)} | id: {n.get('id')}"
            )
        return _truncate("\n".join(lines) + _more_note(nets))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def list_wifi(site_id: str = "") -> str:
    """List WiFi broadcasts (SSIDs) with security type and attached network."""
    logger.info("Executing list_wifi")
    try:
        site_uuid = await _resolve_site(site_id)
        wlans = await _get_all(f"/v1/sites/{site_uuid}/wifi/broadcasts")
        if not wlans:
            return "📊 No WiFi broadcasts returned."
        lines = [f"📶 WiFi broadcasts ({len(wlans)}):"]
        for w in wlans:
            net = w.get("network") or {}
            net_desc = json.dumps(_redact(net), default=str) if net else "n/a"
            lines.append(
                f"- {w.get('name', 'unnamed')} | enabled={w.get('enabled')} | security={_sec_type(w)} | "
                f"type={w.get('type', '?')} | network={net_desc} | id: {w.get('id')}"
            )
        return _truncate("\n".join(lines) + _more_note(wlans))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_firewall_config(site_id: str = "") -> str:
    """Show firewall zones, zone-based firewall policies and ACL rules."""
    logger.info("Executing get_firewall_config")
    try:
        site_uuid = await _resolve_site(site_id)
        zones, zerr = await _try_get_all(f"/v1/sites/{site_uuid}/firewall/zones")
        policies, perr = await _try_get_all(f"/v1/sites/{site_uuid}/firewall/policies")
        acls, aerr = await _try_get_all(f"/v1/sites/{site_uuid}/acl-rules")
        zone_names = {z.get("id"): z.get("name", "?") for z in zones}
        lines = [f"🔒 Firewall zones ({len(zones)}):" if not zerr else f"⚠️ Zones unavailable: {zerr}"]
        for z in zones:
            lines.append(f"- {z.get('name')} | networks={len(z.get('networkIds') or [])} | id: {z.get('id')}")
        lines.append("")
        lines.append(f"🔒 Firewall policies ({len(policies)}):" if not perr else f"⚠️ Policies unavailable: {perr}")
        for p in policies:
            src = p.get("source") or {}
            dst = p.get("destination") or {}
            src_zone = zone_names.get(src.get("zoneId"), src.get("zoneId", "?")) if isinstance(src, dict) else "?"
            dst_zone = zone_names.get(dst.get("zoneId"), dst.get("zoneId", "?")) if isinstance(dst, dict) else "?"
            lines.append(
                f"- {p.get('name', 'unnamed')} | {_policy_action(p)} | {src_zone} → {dst_zone} | "
                f"enabled={p.get('enabled')} | logging={p.get('loggingEnabled')}"
            )
        lines.append("")
        lines.append(f"🔒 ACL rules ({len(acls)}):" if not aerr else f"⚠️ ACL rules unavailable: {aerr}")
        for a in acls:
            lines.append(f"- {a.get('name', 'unnamed')} | {a.get('type')} | {a.get('action')} | enabled={a.get('enabled')}")
        return _truncate("\n".join(lines) + _more_note(policies))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_wan_vpn_config(site_id: str = "") -> str:
    """Show WAN interfaces, VPN servers and site-to-site VPN tunnels."""
    logger.info("Executing get_wan_vpn_config")
    try:
        site_uuid = await _resolve_site(site_id)
        wans, werr = await _try_get_all(f"/v1/sites/{site_uuid}/wans")
        servers, serr = await _try_get_all(f"/v1/sites/{site_uuid}/vpn/servers")
        tunnels, terr = await _try_get_all(f"/v1/sites/{site_uuid}/vpn/site-to-site-tunnels")
        parts = [
            f"🌐 WAN interfaces ({len(wans)}):\n{_dump(wans)}" if not werr else f"⚠️ WAN unavailable: {werr}",
            f"🔒 VPN servers ({len(servers)}):\n{_dump(servers)}" if not serr else f"⚠️ VPN servers unavailable: {serr}",
            f"🔒 VPN tunnels ({len(tunnels)}):\n{_dump(tunnels)}" if not terr else f"⚠️ VPN tunnels unavailable: {terr}",
        ]
        return _truncate("\n\n".join(parts))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def network_health_summary(site_id: str = "") -> str:
    """Summarize network health: offline devices, pending firmware, high CPU/memory, client counts."""
    logger.info("Executing network_health_summary")
    try:
        site_uuid = await _resolve_site(site_id)
        devices = await _get_all(f"/v1/sites/{site_uuid}/devices")
        clients, cerr = await _try_get_all(f"/v1/sites/{site_uuid}/clients")

        by_state = {}
        for device in devices:
            by_state.setdefault(str(device.get("state", "UNKNOWN")).upper(), []).append(device)
        down = [d for d in devices if _device_is_down(d)]
        other = [d for d in devices if not _device_is_down(d) and str(d.get("state", "")).upper() != "ONLINE"]
        updatable = [d for d in devices if d.get("firmwareUpdatable")]
        online = by_state.get("ONLINE", [])[:30]

        sem = asyncio.Semaphore(5)

        async def fetch_stats(device):
            async with sem:
                try:
                    return device, await _get(f"/v1/sites/{site_uuid}/devices/{device.get('id')}/statistics/latest")
                except UniFiError:
                    return device, None

        results = await asyncio.gather(*(fetch_stats(d) for d in online))
        hot = []
        no_stats = []
        for device, stats in results:
            if not stats:
                no_stats.append(str(device.get("name")))
                continue
            cpu = stats.get("cpuUtilizationPct")
            mem = stats.get("memoryUtilizationPct")
            if (isinstance(cpu, (int, float)) and cpu >= 80) or (isinstance(mem, (int, float)) and mem >= 85):
                hot.append(f"{device.get('name')} (CPU {cpu}%, mem {mem}%)")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        lines = [f"📊 Network health — site {site_uuid} — {now}", ""]
        lines.append(f"Devices: {len(devices)} total — " + ", ".join(f"{k}: {len(v)}" for k, v in sorted(by_state.items())))
        if down:
            lines.append("⚠️ Offline:")
            for d in down:
                lines.append(f"  - {d.get('name')} [{d.get('model')}] state={d.get('state')}")
        else:
            lines.append("✅ No devices offline")
        if other:
            lines.append("ℹ️ Not online yet (updating, adopting or similar): " + ", ".join(f"{d.get('name')} ({d.get('state')})" for d in other))
        if updatable:
            lines.append(f"⚠️ Firmware updates available ({len(updatable)}): " + ", ".join(str(d.get("name")) for d in updatable))
        else:
            lines.append("✅ No pending firmware updates reported")
        if hot:
            lines.append("⚠️ High resource usage: " + "; ".join(hot))
        else:
            lines.append(f"✅ No high CPU/memory on {len(online) - len(no_stats)} checked device(s)")
        if no_stats:
            lines.append("ℹ️ Statistics unavailable for: " + ", ".join(no_stats))
        if cerr:
            lines.append(f"⚠️ Clients unavailable: {cerr}")
        else:
            lines.append(f"Clients: {len(clients)} — " + (_count_by_type(clients) or "none"))
        return "\n".join(lines) + _more_note(devices) + _more_note(clients)
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def security_audit(site_id: str = "") -> str:
    """Run a read-only security audit of WiFi, VLANs, firewall and firmware and list findings by severity."""
    logger.info("Executing security_audit")
    try:
        site_uuid = await _resolve_site(site_id)
        devices, derr = await _try_get_all(f"/v1/sites/{site_uuid}/devices")
        nets, nerr = await _try_get_all(f"/v1/sites/{site_uuid}/networks")
        wlans, werr = await _try_get_all(f"/v1/sites/{site_uuid}/wifi/broadcasts")
        zones, zerr = await _try_get_all(f"/v1/sites/{site_uuid}/firewall/zones")
        policies, perr = await _try_get_all(f"/v1/sites/{site_uuid}/firewall/policies")
        findings = Findings()
        enabled_wlans = [w for w in wlans if w.get("enabled", True)]

        if derr:
            findings.add("INFO", "Coverage", f"Firmware and offline-device checks skipped: {derr}")
        _audit_devices(devices, findings)
        if werr:
            findings.add("INFO", "Coverage", f"WiFi checks skipped: {werr}")
        _audit_wifi_security(enabled_wlans, findings)
        if nerr:
            findings.add("INFO", "Coverage", f"Network segmentation checks skipped: {nerr}")
        else:
            _audit_segmentation(nets, enabled_wlans, findings)
        if zerr or perr:
            findings.add("INFO", "Coverage", f"Firewall checks skipped: {zerr or perr}")
        else:
            _audit_firewall(zones, policies, findings)
        _audit_guest_wifi(await _wifi_details(site_uuid, enabled_wlans), nets, findings)
        await _audit_classic(site_id, findings)

        counts = findings.counts()
        lines = [
            f"🔒 Security audit — site {site_uuid}",
            f"Checked: {len(devices)} devices, {len(nets)} networks, {len(wlans)} SSIDs, {len(zones)} zones, {len(policies)} policies",
            "Findings: " + " | ".join(f"{s} {counts[s]}" for s in Findings.SEVERITIES),
            "",
        ]
        if not findings.items:
            lines.append("✅ No issues detected by automated checks. Review firewall policies manually for intent.")
        lines.extend(findings.lines())
        lines.append("")
        lines.append("Note: automated heuristics only. Use get_firewall_config, list_wifi and list_networks to confirm details.")
        note = "".join(_more_note(items) for items in (devices, nets, wlans, zones, policies))
        return _truncate("\n".join(lines) + note)
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_wifi_isolation(site_id: str = "") -> str:
    """Show client isolation, network isolation, hotspot/captive portal, PMF and hidden-SSID settings for every WiFi network."""
    logger.info("Executing get_wifi_isolation")
    try:
        site_uuid = await _resolve_site(site_id)
        wlans = await _get_all(f"/v1/sites/{site_uuid}/wifi/broadcasts")
        nets, _ = await _try_get_all(f"/v1/sites/{site_uuid}/networks")
        net_by_id = {n.get("id"): n for n in nets}
        lines = [f"📶 WiFi isolation settings ({len(wlans)} SSIDs):"]
        for wifi in await _wifi_details(site_uuid, wlans):
            net, _on_default = _wifi_network(wifi, net_by_id)
            net_detail = {}
            if net.get("id"):
                try:
                    net_detail = await _get(f"/v1/sites/{site_uuid}/networks/{net.get('id')}")
                except UniFiError:
                    net_detail = net
            sec = wifi.get("securityConfiguration") or {}
            hotspot = wifi.get("hotspotConfiguration") or {}
            lines.append(
                f"- {wifi.get('name')} | enabled={wifi.get('enabled')} | security={_sec_type(wifi)} | pmf={sec.get('pmfMode', 'n/a') if isinstance(sec, dict) else 'n/a'}\n"
                f"    client isolation (devices on this SSID can't reach each other): {wifi.get('clientIsolationEnabled', 'n/a')}\n"
                f"    network: {net_detail.get('name', net.get('name', 'native/default'))} (VLAN {net_detail.get('vlanId', net.get('vlanId', 'n/a'))}) | "
                f"network isolation (blocked from other VLANs): {net_detail.get('isolationEnabled', 'n/a')} | "
                f"internet access: {net_detail.get('internetAccessEnabled', 'n/a')}\n"
                f"    hotspot/captive portal: {hotspot.get('type', 'none') if isinstance(hotspot, dict) else hotspot} | hidden SSID: {wifi.get('hideName', 'n/a')}"
            )
        return _truncate("\n".join(lines) + _more_note(wlans))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_port_forwards(site_id: str = "") -> str:
    """List port forwarding rules with WAN interface, destination and source restrictions (classic API)."""
    logger.info("Executing get_port_forwards")
    try:
        short_name = (await _site_ref(site_id)).short_name
        rules = await _classic_get(f"/api/s/{short_name}/rest/portforward")
        if not rules:
            return "✅ No port forwarding rules configured."
        enabled = [r for r in rules if r.get("enabled", True)]
        open_all = [r for r in enabled if _forward_open_to_all(r)]
        lines = [f"🔒 Port forwards: {len(rules)} total, {len(enabled)} enabled, {len(open_all)} open to any source"]
        for r in rules:
            flag = " ⚠️ open to the internet" if r in open_all else ""
            lines.append(f"- {_fmt_forward(r)}{flag}")
        return _truncate("\n".join(lines))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_threat_management(site_id: str = "") -> str:
    """Show IDS/IPS (intrusion detection/prevention) mode, enabled categories and related protections (classic API)."""
    logger.info("Executing get_threat_management")
    try:
        short_name = (await _site_ref(site_id)).short_name
        settings = await _classic_settings(short_name)
        ips = settings.get("ips") or {}
        if not ips:
            return f"⚠️ No 'ips' settings block returned. Available setting keys: {', '.join(sorted(k for k in settings if k))}"
        mode = str(ips.get("ips_mode", "unknown"))
        cats = ips.get("enabled_categories") or []
        lines = [
            "🔒 Threat management (IDS/IPS):",
            f"- Mode: {mode} — {IPS_MODES.get(mode.lower(), 'unknown mode')}",
            f"- Enabled signature categories ({len(cats)}): {', '.join(map(str, cats)) if cats else 'none'}",
        ]
        for key in ("honeypot_enabled", "ad_blocking_enabled", "restrict_tor", "restrict_ip_addresses", "dns_filtering", "suppression"):
            if key in ips:
                value = ips.get(key)
                if isinstance(value, (list, dict)):
                    value = f"{len(value)} entr(ies)"
                lines.append(f"- {key}: {value}")
        lines.append(f"\nFull IPS settings:\n{_dump(ips)}")
        return _truncate("\n".join(lines))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_management_settings(site_id: str = "") -> str:
    """Show SSH access and other device management settings for the gateway and adopted devices (classic API)."""
    logger.info("Executing get_management_settings")
    try:
        short_name = (await _site_ref(site_id)).short_name
        settings = await _classic_settings(short_name)
        mgmt = settings.get("mgmt") or {}
        lines = ["🔒 Device management / SSH:"]
        if mgmt:
            keys = mgmt.get("x_ssh_keys") or []
            lines.extend([
                f"- Device SSH enabled: {mgmt.get('x_ssh_enabled', 'n/a')}",
                f"- SSH password login allowed: {mgmt.get('x_ssh_auth_password_enabled', 'n/a')}",
                f"- SSH username: {'default (ubnt) — change it' if str(mgmt.get('x_ssh_username', '')).lower() == 'ubnt' else 'custom (hidden)'}",
                f"- SSH public keys configured: {len(keys) if isinstance(keys, list) else 'n/a'}",
                f"- SSH listens on all interfaces (bind wildcard): {mgmt.get('x_ssh_bind_wildcard', 'n/a')}",
                f"- Auto firmware upgrade: {mgmt.get('auto_upgrade', 'n/a')}",
                f"- LEDs enabled: {mgmt.get('led_enabled', 'n/a')}",
            ])
        else:
            lines.append("- No 'mgmt' settings block returned.")
        for key in ("super_mgmt", "connectivity", "network_optimization"):
            if settings.get(key):
                lines.append(f"\n{key} settings:\n{_dump(settings[key])}")
        lines.append("\nNote: these are the SSH settings UniFi pushes to adopted devices. The console's own SSH toggle (UniFi OS > Settings > Control Plane > Console) is a separate setting and isn't exposed by the Network API.")
        return _truncate("\n".join(lines))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def get_wan_routing(site_id: str = "") -> str:
    """Show each internet connection (Internet 1/2) with failover/load-balancing, policy routes using it, and port forwards bound to it."""
    logger.info("Executing get_wan_routing")
    try:
        site = await _site_ref(site_id)
        lines = ["🌐 Internet connections and routing:"]
        wans, werr = await _try_get_all(f"/v1/sites/{site.uuid}/wans")
        netconf, nerr = await _try_classic(_classic_get(f"/api/s/{site.short_name}/rest/networkconf"))
        if nerr:
            lines.append(f"⚠️ WAN details unavailable from classic API: {nerr}")
            if wans:
                lines.append("Integration API lists: " + ", ".join(str(w.get("name")) for w in wans))
            elif werr:
                lines.append(f"⚠️ Integration API WAN list unavailable: {werr}")
        else:
            wan_confs = [n for n in netconf if str(n.get("purpose", "")).lower() == "wan"]
            wan_by_id = {n.get("_id"): n.get("name") for n in wan_confs}
            for n in wan_confs:
                lines.append(
                    f"- {n.get('name')} ({n.get('wan_networkgroup', '?')}) | enabled={n.get('enabled', True)} | type={n.get('wan_type', '?')} | "
                    f"load balancing={n.get('wan_load_balance_type', 'n/a')} | weight={n.get('wan_load_balance_weight', 'n/a')} | "
                    f"failover priority={n.get('wan_failover_priority', 'n/a')} | VLAN={n.get('wan_vlan', 'none') if n.get('wan_vlan_enabled') else 'none'}"
                )
            routes, rerr = await _try_classic(_classic_get(f"/v2/api/site/{site.short_name}/trafficroutes"))
            lines.append("")
            if rerr:
                lines.append(f"⚠️ Policy-based routes unavailable: {rerr}")
            elif not routes:
                lines.append("Policy-based routes: none (all traffic follows the default WAN / failover order)")
            else:
                lines.append(f"Policy-based routes ({len(routes)}):")
                for r in routes:
                    via = wan_by_id.get(r.get("network_id"), r.get("network_id", "?"))
                    targets = r.get("target_devices") or []
                    match = r.get("matching_target", "?")
                    what = r.get("domains") or r.get("ip_addresses") or r.get("ip_ranges") or r.get("regions") or "internet"
                    lines.append(
                        f"- {r.get('description', 'unnamed')} | enabled={r.get('enabled')} | via={via} | match={match} {json.dumps(_redact(what), default=str)[:120]} | "
                        f"devices={len(targets) if isinstance(targets, list) else targets} | kill switch={r.get('kill_switch_enabled', 'n/a')}"
                    )
        forwards, ferr = await _try_classic(_classic_get(f"/api/s/{site.short_name}/rest/portforward"))
        lines.append("")
        if ferr:
            lines.append(f"⚠️ Port forward bindings unavailable: {ferr}")
        else:
            by_iface = {}
            for f in forwards or []:
                by_iface.setdefault(str(f.get("pfwd_interface", "wan")), []).append(str(f.get("name")))
            lines.append("Port forwards by WAN interface: " + ("; ".join(f"{k}: {', '.join(v)}" for k, v in by_iface.items()) or "none"))
        return _truncate("\n".join(lines))
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def api_get_classic(path: str = "") -> str:
    """Read-only GET of a classic UniFi Network API path, e.g. /api/s/default/rest/firewallrule, /v2/api/site/default/trafficroutes or /api/self/sites."""
    logger.info(f"Executing api_get_classic {path}")
    p, problem = _check_raw_path(path, ("/api/s/", "/v2/api/site/"), ("/api/self/sites",))
    if problem:
        return f"❌ Error: {problem}"
    try:
        data = await _classic_get(p)
        return f"✅ GET {p}\n{_dump(data)}"
    except Exception as e:
        return _error_result(e)


@mcp.tool()
async def api_get(path: str = "", query: str = "") -> str:
    """Read-only GET of any Integration API path starting with /v1/ (e.g. /v1/sites/{id}/dns/policies), optional query string."""
    logger.info(f"Executing api_get {path}")
    p, problem = _check_raw_path(path, ("/v1/",))
    if problem:
        return f"❌ Error: {problem}"
    try:
        params = dict(parse_qsl(query.strip().lstrip("?"))) if query.strip() else None
        data = await _get(p, params)
        return f"✅ GET {p}\n{_dump(data)}"
    except Exception as e:
        return _error_result(e)


# === SERVER STARTUP ===
if __name__ == "__main__":
    logger.info("Starting UniFi MCP server (read-only)...")
    if not UNIFI_HOST:
        logger.warning("UNIFI_HOST not set")
    if not UNIFI_API_KEY:
        logger.warning("UNIFI_API_KEY not set")
    if not UNIFI_VERIFY_SSL:
        logger.info("SSL verification disabled (UniFi consoles use self-signed certificates by default)")
    try:
        mcp.run(transport='stdio')
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)
