# Red Team Agent

Red Team Agent is a Python-based network and Active Directory reconnaissance tool for authorized lab environments. It combines network discovery, service enumeration, Active Directory collection and analysis, finding tracking, a Streamlit dashboard, and an LLM-assisted interface with approval-controlled tool execution.

## Features

### Network discovery and service enumeration
- Discover active hosts using Nmap.
- Enumerate TCP services with version detection.
- Exclude the configured scanning host from service enumeration.
- Store host and service inventory in SQLite.

### Active Directory collection and analysis
- Collect domain information, users, groups, memberships, and password policy over LDAPS.
- Use certificate verification for LDAP connections.
- Resolve primary-group membership.
- Build direct and nested membership paths.
- Identify recognised sensitive groups using SID-based classification.
- Query users with direct or nested paths to sensitive groups.

### Web service discovery
- Identify likely HTTP and HTTPS services from discovered service records.
- Retrieve bounded HTTP metadata, including status code, response headers, page title, forms, same-host links, and selected technology headers.
- Restrict redirects to the original hostname.
- Limit response body size, discovered links, and parsed forms.
- Check for missing HTTP security headers.

Web discovery examines individual service root pages. It does not perform site-wide crawling, authentication testing, or vulnerability exploitation.

### Findings and scan history
- Store findings with stable identities.
- Track findings as active or resolved.
- Preserve finding history across scans.
- Record scan snapshots and metrics.
- Compare completed scans and classify finding changes.
- Reconcile findings only for hosts and AD data checked during the scan.

### Dashboard and AI assistant
- Streamlit dashboard for scan controls, inventory, AD data, findings, scan history, and comparisons.
- AI assistant using configured Gemini or Groq providers.
- Read-only commands for querying stored data.
- MCP tool integration.
- Explicit approval before an MCP tool call is executed.

## Architecture

```text
red-team-agent/
├── app.py
├── main.py
├── mcp_server.py
├── settings.py
├── scanner/
│   ├── network.py
│   ├── nmap.py
│   ├── ad.py
│   ├── ldap.py
│   ├── smb.py
│   └── web.py
├── database/
│   ├── storage.py
│   ├── ad_storage.py
│   ├── ad_queries.py
│   ├── ad_privilege_queries.py
│   └── web_storage.py
├── engine/
│   ├── orchestrator.py
│   ├── rules.py
│   ├── ad_analysis.py
│   └── tool_registry.py
├── llm/
│   ├── agent.py
│   ├── providers.py
│   └── runtime.py
└── tests/
```

### Main components

- `scanner/` — Network, service, LDAP, Active Directory, SMB, and web discovery.
- `database/` — SQLite persistence, inventory queries, AD queries, finding history, and web observations.
- `engine/` — Scan orchestration, detection rules, AD privilege analysis, and provider tool-schema conversion.
- `llm/` — LLM providers, agent command handling, and MCP runtime.
- `app.py` — Streamlit dashboard and AI assistant.
- `main.py` — Command-line full scan entry point.
- `mcp_server.py` — MCP server exposing scan and stored-data query tools.

## Requirements

- Python environment with the packages listed in `requirements.txt`.
- Nmap installed and available on the system path.
- Network access to the authorised lab targets.
- An LDAPS endpoint and a trusted CA certificate for Active Directory collection.
- LLM provider credentials if using the AI assistant.

## Installation

Clone the repository and enter the project directory:

```bash
git clone <repository-url>
cd red-team-agent
```

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install Python dependencies:

```bash
pip install -r requirements.txt
```

Install Nmap using your operating system's package manager if it is not already installed.

On Kali Linux:

```bash
sudo apt update
sudo apt install nmap
```

## Configuration

Copy the example configuration:

```bash
cp .env.example .env
```

Edit `.env` and configure the target network, scanning host IP, domain controller IP, Active Directory settings, LDAP credentials, CA certificate path, and LLM provider settings as required.

The configuration is loaded by `settings.py`. Values in `.env` are local configuration and should not be committed.

The source configuration contains example network and domain values. Set these to match your authorised lab before scanning.

Do not use the example values as real credentials or target information.

## Running the application

### Streamlit dashboard

```bash
streamlit run app.py
```

The dashboard provides scan controls, host and service inventory, Active Directory information, privilege analysis, findings, scan history, and the AI assistant.

### Command-line full scan

```bash
python main.py
```

The CLI requests the LDAP password and runs the full scan.

### MCP server

```bash
python mcp_server.py
```

The MCP server uses stdio transport. Configure it in an MCP-compatible client using the appropriate Python interpreter and path to `mcp_server.py`.

The server exposes active scan tools as well as read-only tools for findings, inventory, scan history, comparisons, and Active Directory queries. Active LDAP tools require the configured LDAP password.

## Scan workflow

A full scan performs the following operations:

1. Discover hosts on the configured network.
2. Enumerate services on discovered hosts, excluding the configured scanning host.
3. Collect web metadata from likely web services.
4. Identify the domain controller using configured information and discovered services.
5. Collect Active Directory data when LDAP collection is available.
6. Analyse stored and collected AD membership relationships.
7. Run detection rules.
8. Persist inventory, findings, scan snapshots, and metrics.

Scan data and findings are stored in SQLite. The database file is `redteam.db`.

## Finding detection

The current rules include detection of:

- Domain controller services.
- SMB exposure.
- LDAP and LDAPS exposure.
- Discovered Active Directory users.
- Direct and nested paths to recognised sensitive AD groups.
- Missing selected HTTP security headers.

The current rules assign informational severity. Findings are reconnaissance observations and should not automatically be interpreted as confirmed vulnerabilities.

## Active Directory privilege analysis

The privilege analysis identifies direct and nested membership paths to recognised sensitive groups using group SIDs and stored membership relationships.

A reported membership path indicates a relationship in the collected inventory. It does not, by itself, prove that the account can perform a particular action or that the environment is misconfigured.

## Database and scan history

The SQLite database stores:

- Hosts and discovered services.
- Basic user inventory.
- Active Directory domains, users, groups, memberships, and membership paths.
- Web observations.
- Findings and finding lifecycle status.
- Scan runs, finding snapshots, and scan metrics.

Completed scans record snapshots that can be compared to identify added, resolved, reactivated, changed, unchanged, and removed findings.

## Testing

Run the test suite from the project root:

```bash
python -m unittest discover -v
```

The tests cover database storage and migrations, finding rules, scan orchestration, AD analysis and queries, agent command handling, LLM history, scan snapshots, and web discovery.

## Limitations

- This project is intended for authorised lab and assessment environments.
- Nmap discovery and service enumeration depend on network reachability and scan permissions.
- LDAP collection requires valid configuration and trusted LDAPS certificates.
- Web discovery is bounded and does not crawl an entire website.
- Technology identification is based on response headers and is not comprehensive fingerprinting.
- Missing security headers are observations, not proof of exploitability.
- AD privilege paths are based on the collected inventory and may not represent every effective permission.
- LLM output can be incorrect. Review proposed tool calls and approve only actions you intend to run.

## Security

Use this tool only against systems you own or are explicitly authorised to assess.

Keep `.env`, credentials, certificates containing sensitive material, and local database files out of version control. Review tool arguments before approving active scans or enumeration.

The project is designed for reconnaissance and analysis. It is not an exploitation framework.
