# CLAUDE.md — UniFi MCP Server

## What this is
A read-only MCP server (Python, FastMCP, Docker) wrapping the UniFi Network Integration API so Claude can monitor a UniFi network and recommend network/security configuration changes. It must never modify the network.

## API facts
- Base URL: `{UNIFI_HOST}{UNIFI_API_PREFIX}` where the prefix defaults to `/proxy/network/integration` (UniFi OS consoles). Self-hosted Network app uses `/integration`.
- Auth: header `X-API-KEY: <key>`.
- List responses: `{offset, limit, count, totalCount, data: [...]}`. Max `limit` is 200 (vouchers: 1000). `_get_all()` pages through with offset/limit.
- Optional `filter` query param on list endpoints, e.g. `and(type.eq('WIRED'),name.like('ap*'))` (usable via `api_get`).
- Endpoints used (all GET): `/v1/info`, `/v1/sites`, `/v1/sites/{siteId}/devices`, `/devices/{id}`, `/devices/{id}/statistics/latest`, `/clients`, `/networks`, `/wifi/broadcasts`, `/firewall/zones`, `/firewall/policies`, `/acl-rules`, `/wans`, `/vpn/servers`, `/vpn/site-to-site-tunnels`.
- Other read-only endpoints available through `api_get`: `/dns/policies`, `/traffic-matching-lists`, `/radius/profiles`, `/device-tags`, `/hotspot/vouchers`, `/networks/{id}/references`, `/clients/{id}`, `/v1/pending-devices`, `/v1/dpi/categories`, `/v1/dpi/applications`, `/v1/countries`.
- WiFi `securityConfiguration.type` enum: OPEN, WPA2_PERSONAL, WPA3_PERSONAL, WPA2_WPA3_PERSONAL, WPA2_ENTERPRISE, WPA3_ENTERPRISE, WPA2_WPA3_ENTERPRISE. `pmfMode`: REQUIRED, OPTIONAL.
- Reference spec: https://developer.ui.com/network/v11.1.61/gettingstarted (OpenAPI JSON at apidoc-cdn.ui.com/network/<version>/integration.json).
- Newer endpoints 404 on older Network versions. `_try_get_all()` turns a 404 (and only a 404) into a warning instead of failing the whole tool. Every other error (401, 403, timeout, 5xx) is raised. `UniFiError.status` carries the HTTP status.
- `_get_all()` returns an `ItemList`. It stops at `MAX_ITEMS` (5000) and sets `.truncated`; tools append `_more_note(items)` so the cut-off is visible.

## Classic (legacy) API
- Base: `{UNIFI_HOST}{UNIFI_CLASSIC_PREFIX}` (default `/proxy/network`). Site is the short name (`internalReference`, usually `default`).
- `_site_ref(site_id)` returns `SiteRef(uuid, short_name)`. `site_id` may be the UUID or the short name. `UNIFI_SITE_NAME` applies only when no `site_id` is passed. An unknown site raises `UniFiError`; never fall back to `default`.
- `_classic_get()` sends X-API-KEY, the same key as the Integration API. There is no username/password login fallback. Classic responses are `{meta:{rc}, data:[...]}`; v2 responses are bare JSON.
- Endpoints used: `/api/s/{site}/rest/portforward`, `/api/s/{site}/rest/setting` (keys `ips`, `mgmt`), `/api/s/{site}/rest/networkconf` (purpose=wan, `wan_networkgroup` WAN/WAN2, `wan_load_balance_type`, `wan_failover_priority`), `/v2/api/site/{site}/trafficroutes` (policy routes; `network_id` = WAN `_id`).
- Port forward fields: `pfwd_interface` (wan/wan2/both/all), `src`, `src_limiting_enabled`, `src_firewall_group_id`, `dst_port`, `fwd`, `fwd_port`, `proto`.
- IPS `ips_mode`: disabled / ids / ips / ipsInline. SSH: `mgmt.x_ssh_enabled`, `x_ssh_auth_password_enabled`.
- Console (UniFi OS) SSH is not exposed by the Network API; only device SSH is.
- Client isolation comes from the Integration API detail endpoint: `wifi/broadcasts/{id}.clientIsolationEnabled`; network isolation from `networks/{id}.isolationEnabled`.
- Never call `/cmd/` endpoints; `api_get_classic` blocks them.

## Secret redaction
- `_dump()` runs `_redact()` on everything. Redacted: every `x_`-prefixed value (UniFi's marker for hidden fields) except `SAFE_X_KEYS`, plus any key matching `SECRET_KEY_PATTERN` (passphrase, password, passwd, secret, psk, shared key, token, private key, mgmt/iapp/auth/api key, hash, credential). Booleans are never redacted.
- Any new tool that prints API data must go through `_dump()` or `_redact()`; never `json.dumps()` raw API objects or print dict items directly.
- `api_get` and `api_get_classic` validate with `_check_raw_path()`. It refuses `FORBIDDEN_PATH_CHARS` (`%`, `\`, `#`, `?`, whitespace), `..` and `//`, and checks `BLOCKED_PATH_PATTERN` (vouchers, hotspot operators, accounts, admins, backups, `/cmd`, `/upd`, `/set`) on both the raw and the URL-decoded path.
- Error messages never include raw response text. `_error_detail()` parses the JSON body, runs `_redact()`, and keeps only `statusName`, `code`, `message` and classic `meta.msg`, capped at 200 chars. A non-JSON body is omitted.
- Leak test (in `tests/test_server.py`): plant marker secrets in every mock response, run all tools, check the output for the marker. Must be zero.
- `_env()` treats the gateway's `<UNKNOWN>` placeholder for unset secrets as empty.

## Hard rules (Claude Desktop / Docker MCP gateway compatibility)
1. No `@mcp.prompt()` decorators; no `prompt=` argument to `FastMCP()`.
2. No `typing` module hints (`Optional`, `List[...]`, etc.).
3. Tool parameters are `str` with default `""`; never `None`. Validate with `.strip()`.
4. Tool docstrings are ONE line only. Multi-line docstrings crash the gateway.
5. Every tool returns a `str` and catches exceptions, returning `❌ Error: ...`.
6. Log to stderr only. Never log the API key.
7. Keep `mcp[cli]>=1.2.0,<2` pinned. SDK 2.x renamed FastMCP. `httpx` is pinned `>=0.28,<1`.

## Read-only guarantee
- Only `_http_get()` sends requests and it only issues `client.get`. `_get()` (Integration API) and `_classic_get()` (classic API) call it and map status codes to `UniFiError`.
- Do not add POST/PUT/PATCH/DELETE helpers or tools (device restart, PoE cycle, voucher creation, etc.) unless the user explicitly asks for write capability. If ever added, gate them behind an env var like `UNIFI_ALLOW_WRITES=true`, off by default.
- `api_get` only accepts paths starting with `/v1/`. `api_get_classic` only accepts `/api/s/`, `/v2/api/site/` and exactly `/api/self/sites` (lists site short names).

## Code layout (`unifi_server.py`)
- Config from env: UNIFI_HOST, UNIFI_API_KEY, UNIFI_SITE_ID, UNIFI_API_PREFIX, UNIFI_VERIFY_SSL, UNIFI_CLASSIC_PREFIX, UNIFI_SITE_NAME.
- HTTP: `_http_get` (the only sender), `_get`, `_get_all`, `_try_get_all`, `_classic_get`, `_try_classic`, `_classic_settings`, `_error_detail`, `UniFiError` (friendly messages for 401/403/404/connection/timeout, plus `.status`).
- Sites: `_resolve_site` (Integration UUID only), `_site_ref` (UUID + classic short name).
- Output: `_truncate` (12k char cap), `_dump`, `_more_note`, `_error_result` (logs and returns `❌ Error: ...`).
- Shared rules: `_device_is_down` (`DOWN_STATES`), `_policy_action`, `_policy_origin`, `_is_custom_policy`, `_is_reply_only`, `_wifi_network`, `_wifi_details`, `_forward_source`, `_count_by_type`, `_check_raw_path`. Use these instead of re-implementing the logic in a tool.
- Audit: `Findings` (severity-ordered collector) and one function per check: `_audit_devices`, `_audit_wifi_security`, `_audit_segmentation`, `_audit_firewall`, `_audit_guest_wifi`, `_audit_forwards`, `_audit_settings`, `_audit_classic`.
- Tools: get_controller_info, list_sites, list_devices, get_device_details, get_device_stats, list_clients, list_networks, list_wifi, get_firewall_config, get_wan_vpn_config, network_health_summary, security_audit, get_wifi_isolation, get_port_forwards, get_threat_management, get_management_settings, get_wan_routing, api_get_classic, api_get.
- `network_health_summary` fetches stats for up to 30 online devices, 5 at a time; thresholds CPU ≥ 80%, memory ≥ 85%. 'Offline' means `DOWN_STATES` (OFFLINE, CONNECTION_INTERRUPTED, ISOLATED), the same set `security_audit` uses. Other non-ONLINE states (UPDATING, ADOPTING) are listed separately as 'not online yet'.
- `security_audit` heuristics: OPEN/legacy SSIDs (HIGH), ALLOW policies from an External/Internet/WAN zone (HIGH), firmware updates and offline devices (MEDIUM), single network / no VLANs / all SSIDs on one network (MEDIUM), WPA2-only SSIDs and disabled custom policies (LOW), logging off and no guest/DMZ zone (INFO). Plus: guest SSID client isolation off or guest on default VLAN (MEDIUM), port forwards open to any source (MEDIUM) / source-limited (LOW), IPS off (MEDIUM) / IDS-only (LOW), device SSH with password login (MEDIUM). Classic checks that can't run are reported as INFO 'Coverage' findings naming exactly which checks were skipped (one combined finding when both classic calls fail the same way). Integration endpoints that 404 are also Coverage findings.
- Audit rule details:
  - ALLOW from an External zone: skip SYSTEM_DEFINED rules and reply-only (RELATED/ESTABLISHED) rules. DERIVED rules are checked; their finding says UniFi generated the rule, often from a port forward.
  - 'Custom' policies for the disabled/logging checks exclude SYSTEM_DEFINED and DERIVED.
  - Guest on the default network: the SSID has no `networkId`, or its network has `default: true` or VLAN None/0/1.
  - Port forward source: when `src_limiting_enabled` is present it decides alone; leftover `src`/group values are ignored when it is false. Older versions without the flag count a group ID or a non-any `src` as limited.
  - IPS mode missing or not one of `IPS_MODES` gives an INFO finding. Device SSH enabled with key-only auth gives an INFO finding.
  - 'No guest/hotspot/DMZ zone' (INFO) fires whenever none of those zone names exist, whatever the zone count.
- Extra output beyond the audit: `get_threat_management` also shows honeypot, ad blocking, Tor and similar IPS keys; `get_management_settings` also shows auto-upgrade, LEDs, bind-wildcard and the redacted `super_mgmt`, `connectivity` and `network_optimization` blocks. It compares `x_ssh_username` to `ubnt` but never prints it.

## When recommending changes to the user
- Treat audit output as leads; confirm with the detail tools before recommending.
- Explain where in the UniFi UI the change is made; this server cannot apply it.
- Port-forward rules show up as ALLOW policies from the External zone; ask whether each is still needed rather than calling it a breach.

## Adding a tool
1. Add an `async def` with `@mcp.tool()`, one-line docstring, `str = ""` params, try/except returning a string.
2. Rebuild the image; the profile picks up tools from the server at start-up (definition lives in `~/.docker/mcp/catalogs/unifi-server.yaml`).
3. Update readme.txt, and add mock routes and checks for the new tool to `tests/test_server.py` (including the leak test list).
4. `docker build -t unifi-mcp-server .` and restart Claude Desktop.

## Testing
- `python -c "import ast; ast.parse(open('unifi_server.py').read())"` for syntax.
- `echo '{"jsonrpc":"2.0","method":"tools/list","id":1}' | python unifi_server.py`
- Offline suite (mocks every call, includes the leak test): `docker run --rm -v "$PWD":/src:ro --entrypoint python unifi-mcp-server:latest -I /src/tests/test_server.py`. Must print `0 failure(s)`.
- Against a real console: `docker mcp tools call --gateway-arg=--profile=profile get_controller_info`, then `list_sites`, then every other tool.
