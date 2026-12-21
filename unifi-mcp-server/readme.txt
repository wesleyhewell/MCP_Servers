# UniFi MCP Server

A Model Context Protocol (MCP) server that gives Claude read-only access to a UniFi Network console (UDM, UDR, UCG, Cloud Key, or self-hosted Network application) for network monitoring and security recommendations.

## Purpose

This MCP server provides a secure, read-only interface for AI assistants to inspect UniFi devices, clients, WiFi, VLANs, firewall and VPN configuration, and to produce health summaries and security audit findings. It only ever sends HTTP GET requests. It cannot change, restart, or delete anything.

## Features

### Current Implementation
- **`get_controller_info`** - Confirms the connection and shows the Network application version
- **`list_sites`** - Lists sites and their IDs
- **`list_devices`** - Lists gateways, switches and APs with state, IP, MAC and firmware update status
- **`get_device_details`** - Full JSON details for one device (ports, radios, features)
- **`get_device_stats`** - Live uptime, CPU, memory, load and uplink stats for one device
- **`list_clients`** - Connected clients, optionally filtered by WIRED, WIRELESS, VPN or TELEPORT
- **`list_networks`** - Networks/VLANs with VLAN IDs
- **`list_wifi`** - SSIDs with security type (OPEN, WPA2, WPA3...) and attached network
- **`get_firewall_config`** - Firewall zones, zone-based policies and ACL rules
- **`get_wan_vpn_config`** - WAN interfaces, VPN servers and site-to-site tunnels
- **`network_health_summary`** - Offline devices (OFFLINE, CONNECTION_INTERRUPTED, ISOLATED), devices not online yet (updating, adopting), pending firmware, high CPU (≥ 80%) or memory (≥ 85%), client counts
- **`security_audit`** - Heuristic audit of WiFi security, VLAN segmentation, firewall exposure, firmware, port forwards, IDS/IPS and SSH, with HIGH/MEDIUM/LOW/INFO findings. A check that can't run (endpoint missing on this Network version, classic API rejected) is reported as an INFO 'Coverage' finding; other errors such as a rejected key or a timeout stop the audit with an error
- **`get_wifi_isolation`** - Client isolation, network (VLAN) isolation, captive portal, PMF and hidden-SSID settings per SSID
- **`get_port_forwards`** - Port forwarding rules, which WAN they are bound to, and whether they are open to any source (classic API)
- **`get_threat_management`** - IDS/IPS mode (off / detect / block) and enabled signature categories (classic API)
- **`get_management_settings`** - Device SSH (enabled, password login, keys) and related management settings (classic API)
- **`get_wan_routing`** - Internet 1 / Internet 2 failover or load-balancing, policy-based routes per WAN, port forwards per WAN (classic API)
- **`api_get_classic`** - Read-only GET of any classic API path under /api/s/<site>/ or /v2/api/site/<site>/, plus /api/self/sites (lists site short names). Command and credential endpoints are blocked
- **`api_get`** - Read-only GET of any other Integration API path under /v1/ (e.g. DNS policies, RADIUS profiles, device tags)

### Classic API access
Port forwards, IDS/IPS, SSH and WAN routing are not in UniFi's official Integration API. The server reads them from the older "classic" API using the same API key. If a console rejects the key there, those tools return a clear message and security_audit marks the checks as skipped.

Secrets (WiFi passphrases, RADIUS secrets, SSH passwords/keys, tokens) are redacted from all tool output.

All site-scoped tools take an optional `site_id`. If omitted, the server uses UNIFI_SITE_ID if set, otherwise the first site the key can see. Classic API tools also accept the site's short name (e.g. `default`) and return an error for a site that doesn't exist.

Lists are read 200 items at a time, up to 5000 items. If a list is longer, the tool output says it was cut off.

## Prerequisites

- Docker Desktop with MCP Toolkit enabled
- Docker MCP CLI plugin (`docker mcp` command)
- UniFi Network application 9.0 or newer (10.x+ recommended; firewall zones, WiFi broadcasts, WAN and VPN endpoints need newer versions)
- A UniFi API key: UniFi console > Settings > Control Plane > Integrations > Create API Key (older versions: Settings > Integrations)
- The machine running Docker must be able to reach the console's IP on your LAN (port 443)

Tip: create the API key from a local admin account with the least privilege you are comfortable with. The key inherits that account's permissions; this server only reads.

## Configuration (environment variables)

| Variable | Required | Default | Notes |
|---|---|---|---|
| UNIFI_HOST | yes | - | e.g. https://192.168.1.1 (set as Docker secret unifi.host) |
| UNIFI_API_KEY | yes | - | set as Docker secret unifi.api_key |
| UNIFI_SITE_ID | no | first site | site UUID from list_sites |
| UNIFI_API_PREFIX | no | /proxy/network/integration | use /integration for a self-hosted Network app or older Cloud Key |
| UNIFI_VERIFY_SSL | no | false | consoles use self-signed certs; set true if you installed a trusted cert |
| UNIFI_CLASSIC_PREFIX | no | /proxy/network | use empty string for a self-hosted Network app |
| UNIFI_SITE_NAME | no | from site | classic site short name, e.g. default. Used only when a tool is called without site_id |

## Setup

The server runs as a Docker image. The Docker MCP Toolkit starts it on demand through its MCP gateway and passes your UniFi details to it as secrets. Setup has six steps.

### 1. Create a UniFi API key
In the UniFi console, open Settings > Control Plane > Integrations and create an API key (older versions: Settings > Integrations). Copy it now; the console shows it once.

### 2. Build the image
From this directory:

```bash
docker build -t unifi-mcp-server .
```

The image is tagged `unifi-mcp-server:latest`, the name the catalog entry below refers to. Rebuild after every change to `unifi_server.py`.

### 3. Store the secrets
Docker keeps these in the OS keychain. They are never written to a file in this repo.

```bash
docker mcp secret set unifi.host=https://192.168.1.1     # your console's address
docker mcp secret set unifi.api_key=<your-api-key>

docker mcp secret ls    # check the names; values are not shown
```

Tip: a space before a command keeps it out of zsh history if `HIST_IGNORE_SPACE` is set. Otherwise, clear the secret lines from your shell history afterwards.

### 4. Create the catalog entry (unifi-server.yaml)
`unifi-server.yaml` is a catalog entry: a short file that tells the Docker MCP Toolkit what this server is called, which image to run, and which secrets to pass in as environment variables. It holds secret *names* only, never values, so it is safe to keep or share.

Save it as `~/.docker/mcp/catalogs/unifi-server.yaml` (the directory where the Toolkit keeps its catalogs):

```yaml
name: unifi
title: UniFi Network
type: server
image: unifi-mcp-server:latest
description: Read-only UniFi Network monitoring and security recommendations
secrets:
  - name: unifi.host
    env: UNIFI_HOST
  - name: unifi.api_key
    env: UNIFI_API_KEY
```

Each `name` must match a secret from step 3, and each `env` is the variable the server reads (see Configuration). This entry passes secrets only, so the other variables (UNIFI_SITE_ID, UNIFI_API_PREFIX, UNIFI_VERIFY_SSL, ...) keep their defaults, which suit UniFi OS consoles (UDM, UDR, UCG, Cloud Key Gen2+).

### 5. Add the server to a profile and connect Claude
Add the entry to your Toolkit profile, from the catalogs directory:

```bash
cd ~/.docker/mcp/catalogs
docker mcp profile server add <profile-name> --server file://./unifi-server.yaml
docker mcp profile server ls
```

Use `docker mcp profile list` to see your profile names, or create one first in Docker Desktop's MCP Toolkit. If the profile isn't connected to Claude yet, connect it in Docker Desktop (MCP Toolkit > Clients) or with `docker mcp client connect claude-desktop`. Then restart Claude Desktop.

The gateway reads the server's tool list when it starts the container, so new or changed tools need only a rebuild (step 2) and a Claude Desktop restart. Re-add the entry only when you change `unifi-server.yaml`.

#### Claude Code
Claude Code does not use Docker Desktop's client connections. Register the gateway with it directly:

```bash
claude mcp add unifi -- docker mcp gateway run --profile <profile-name>
claude mcp get unifi    # should show Status: ✔ Connected
```

This loads every server in the profile (for example obsidian too), not only UniFi. By default the entry has local scope: it is available only when you start Claude Code in the directory where you ran the command. Add `-s user` to make it available in every directory. To remove it: `claude mcp remove unifi -s local` (or `-s user`).

### 6. Check it works
In Claude Desktop or Claude Code, ask "Is my UniFi API connection working?" This runs `get_controller_info`. Then ask "What sites do I have?"

To test without Claude, call tools through the gateway from a terminal. All tools are read-only, so this is safe on a live console:

```bash
docker mcp tools call --gateway-arg=--profile=<profile-name> get_controller_info
docker mcp tools call --gateway-arg=--profile=<profile-name> list_sites
docker mcp tools call --gateway-arg=--profile=<profile-name> get_device_stats device_id=<id>
```

Without `--gateway-arg=--profile=...`, the gateway exposes only its own management tools and replies `unknown tool "get_controller_info"`.

Checks to run after a change:
- The image is newer than `unifi_server.py`: compare `docker image inspect unifi-mcp-server:latest --format '{{.Created}}'` with the file's time.
- Every tool returns without `❌ Error`.
- No secrets appear in any tool output. Search it for passphrase, password, psk, token and unredacted `x_` values. `x_mesh_essid` and `x_element_essid` are allowed.
- `api_get` and `api_get_classic` refuse vouchers, `/rest/account`, `/stat/admin`, `/cmd`, `..`, `//`, `%`-encoded paths, `\`, `#`, inline `?`, spaces, full URLs, and `api_get` paths that do not start with `/v1/`.

The offline test suite mocks every API call, so it needs no console. It covers the path guard, error redaction, the audit heuristics, site resolution, and a leak test that plants marker secrets in every mock response and checks no tool prints them. Run it in the image after a rebuild, from this directory:

```bash
docker run --rm -v "$PWD":/src:ro --entrypoint python unifi-mcp-server:latest -I /src/tests/test_server.py
```

It prints PASS or FAIL per check and exits non-zero on any failure.

## Usage Examples

In Claude Desktop or Claude Code, you can ask:
- "Is my UniFi API connection working?" (get_controller_info)
- "What sites do I have?" (list_sites)
- "List all my UniFi devices and which need firmware updates." (list_devices)
- "Show me the port details on my main switch." (get_device_details)
- "How is my gateway's CPU and memory doing?" (get_device_stats)
- "Which wireless clients are connected right now?" (list_clients)
- "What VLANs do I have set up?" (list_networks)
- "Are any of my SSIDs using weak security?" (list_wifi)
- "Walk me through my firewall rules." (get_firewall_config)
- "Show my WAN and VPN setup." (get_wan_vpn_config)
- "Give me a health check of my network." (network_health_summary)
- "Run a security audit and tell me what to fix first." (security_audit)
- "Is client isolation on for my guest Wi-Fi?" (get_wifi_isolation)
- "What ports am I forwarding, and are any open to the whole internet?" (get_port_forwards)
- "Is IDS/IPS turned on?" (get_threat_management)
- "Is SSH enabled on my devices?" (get_management_settings)
- "What uses my second internet connection?" (get_wan_routing)
- "Show my DNS policies." (api_get with /v1/sites/{siteId}/dns/policies)

## Development

### Local Testing

```bash
# Set environment variables for testing
export UNIFI_HOST="https://192.168.1.1"
export UNIFI_API_KEY="your-api-key"

# Install dependencies
pip install -r requirements.txt

# Run directly
python unifi_server.py

# Test MCP protocol
echo '{"jsonrpc":"2.0","method":"tools/list","id":1}' | python unifi_server.py

# Quick API check without MCP
curl -k -H "X-API-KEY: $UNIFI_API_KEY" "$UNIFI_HOST/proxy/network/integration/v1/sites"
```

### Adding New Tools

1. Add an `async def` to `unifi_server.py`, decorated with `@mcp.tool()`, with a one-line docstring, `str = ""` parameters, and a try/except that returns a string (see CLAUDE.md for the full rules)
2. Pass any API data through `_dump()` so secrets are redacted
3. Add the tool to the Features list in this readme
4. Add mock routes and checks for it to `tests/test_server.py`, including the leak test list
5. Rebuild the Docker image, run the offline tests (see Check it works), and restart Claude Desktop (the catalog entry does not list tools, so it needs no change)

## Troubleshooting

### Tools Not Appearing
- Verify the image exists: `docker images unifi-mcp-server`
- Check `image:` in `~/.docker/mcp/catalogs/unifi-server.yaml` is `unifi-mcp-server:latest`
- Check the server is in your profile: `docker mcp profile server ls`
- Check the profile is connected to Claude Desktop: `docker mcp client ls`
- Restart Claude Desktop
- Claude Code: run `claude mcp get unifi`. If it is not found, you are probably in a different directory from where it was added with local scope. Add it again with `-s user`.

### Authentication Errors
- "API key rejected (401)": regenerate the key and re-run `docker mcp secret set unifi.api_key=...`
- Verify secrets with `docker mcp secret list`
- Ensure secret names in `unifi-server.yaml` match `docker mcp secret ls`
- Classic tools (port forwards, IDS/IPS, SSH, WAN routing) say the key was rejected: this console doesn't accept API keys on the classic API; the other tools still work

### Connection Errors
- "Cannot connect": check UNIFI_HOST includes https:// and the console IP is reachable from the Docker host
- "Non-JSON response" or 404 on /v1/sites: try UNIFI_API_PREFIX=/integration (self-hosted Network app)
- 404 on specific endpoints (wans, vpn, firewall zones): your Network application version is older than that endpoint; update the console

### MCP SDK version
- requirements.txt pins `mcp<2`. MCP Python SDK 2.x renamed FastMCP and will not run this code unchanged.

## Security Considerations

- Read-only: only GET requests are sent; api_get rejects paths outside /v1/; api_get_classic only accepts /api/s/<site>/ and /v2/api/site/<site>/ paths and /api/self/sites; both refuse endpoints that hold credentials or send commands (vouchers, hotspot operators, accounts, admins, backups, /cmd, /upd, /set) and paths with `..`, `//`, `%` encoding, `\`, `#`, `?` or spaces
- Error messages carry only the console's error code and message from a redacted JSON body; raw response text is never shown
- Passphrases, passwords, secrets, tokens and SSH keys are redacted from all output
- All secrets stored as Docker MCP secrets in the OS keychain; `unifi-server.yaml` holds secret names only
- Never hardcode credentials
- Running as non-root user
- API key is sent only in the request header and never logged
- SSL verification is off by default because UniFi consoles ship self-signed certificates; only use this on a trusted LAN, or install a trusted cert and set UNIFI_VERIFY_SSL=true
