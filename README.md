# Red Team Agent — Technical Documentation

## 1. Project Overview

Red Team Agent is a Python-based security assessment and investigation tool for a controlled network and Active Directory environment.

The system combines:

- Network host discovery
- Service and version detection
- Web service metadata collection
- Active Directory enumeration over LDAPS
- Active Directory group membership analysis
- Rule-based finding generation
- SQLite persistence and scan history
- A Streamlit dashboard
- An LLM-based assistant with MCP tool integration

The project is designed around a separation between **data collection**, **analysis**, **persistence**, and **presentation**.

Scanners collect observations from the environment. Analysis code derives relationships and findings from those observations. The database stores inventory and scan history. The dashboard and assistant provide interfaces for reviewing the stored information and initiating permitted operations.

The system is not an autonomous exploitation framework. Its current implementation focuses on reconnaissance, inventory, security observations, and investigation.

---

## 2. Architecture

```text
                    User
                     |
          +----------+----------+
          |                     |
     Streamlit UI            CLI
       app.py               main.py
          |                     |
          +----------+----------+
                     |
              Orchestrator
          engine/orchestrator.py
                     |
       +-------------+-------------+
       |             |             |
   Network       Service       Active
  Discovery      Scanning      Directory
       |             |         Enumeration
       |             |             |
 scanner/       scanner/       scanner/
 network.py     nmap.py        ad.py
                     |
                 Web Scan
               scanner/web.py
                     |
             Analysis and Rules
           engine/ad_analysis.py
              engine/rules.py
                     |
                Persistence
              database/*.py
                     |
                  SQLite
               redteam.db
```

The AI assistant and MCP server provide additional ways to interact with the system:

```text
Streamlit AI Assistant
        |
    LLM Runtime
        |
    LLM Provider
        |
  Agent / Tool Registry
        |
     MCP Server
        |
  MCP Tool Functions
        |
  Orchestrator or
  Read-only DB Queries
```

### Design responsibilities

| Component | Responsibility |
|---|---|
| `scanner/` | Collect observations from network and directory services |
| `engine/` | Coordinate scans and analyze collected data |
| `database/` | Persist inventory, findings, snapshots, and query results |
| `llm/` | Manage assistant interactions and model integrations |
| `mcp_server.py` | Expose scan and investigation functions as MCP tools |
| `app.py` | Streamlit dashboard and AI assistant interface |
| `main.py` | Command-line full-scan entry point |
| `settings.py` | Load configuration and provide application settings |

---

## 3. Scan Execution

The main scan workflow is coordinated by `engine/orchestrator.py`.

The orchestrator is responsible for invoking the scanners in the correct order, passing collected data to analysis functions, and persisting the resulting state.

### Full scan sequence

A full scan follows this general sequence:

1. Initialize the database and required tables.
2. Discover hosts on the configured network.
3. Enumerate services on discovered hosts.
4. Exclude the configured scanning host from target service scanning.
5. Identify web services and collect web metadata.
6. Identify the domain controller using configured information and discovered services.
7. Enumerate Active Directory data when LDAP credentials are available.
8. Analyze Active Directory privilege relationships.
9. Generate findings from the collected observations.
10. Persist inventory, directory data, findings, and scan snapshots.
11. Record scan metrics and completion status.

The orchestrator uses the collected results as inputs to later stages. This keeps scanner modules focused on collection instead of embedding database and dashboard logic into each scanner.

### Why use an orchestrator?

Without an orchestrator, each scanner could independently decide when to run, where to store its results, and how to handle failures. That would make the overall workflow difficult to reason about.

The orchestrator provides one place to manage scan ordering and persistence. It also makes the full scan reproducible and gives the application a consistent scan lifecycle.

---

## 4. Network Discovery

Implemented in `scanner/network.py`.

Network discovery uses Nmap host discovery:

```python
nmap.PortScanner().scan(
    hosts=network,
    arguments="-sn"
)
```

The `-sn` option performs host discovery without a port scan.

The scanner extracts information such as:

- IP address
- Host status
- Hostname, when available

This stage produces the initial list of hosts for service enumeration.

### Why separate host discovery from service scanning?

Host discovery and service scanning answer different questions.

Host discovery asks:

> Which hosts appear to be reachable on the target network?

Service scanning asks:

> Which ports and services are exposed by those hosts?

Separating these stages avoids running a more detailed service scan against every possible address before determining which hosts appear active.

---

## 5. Service Enumeration

Implemented in `scanner/nmap.py`.

The service scanner uses Nmap version detection with:

```text
-sV --version-light
```

The configured port selection includes:

```text
1-1024,3000,5000,8000,8080,8443,8888,9000
```

The scanner records information including:

- Host IP address
- Port number
- Protocol
- Service name
- Product
- Version

This information is stored as service inventory and later used by analysis rules.

### Service observations versus vulnerabilities

A detected service is an observation, not automatically a vulnerability.

For example, finding TCP port 445 indicates that an SMB-related service is exposed. It does not by itself prove that the service is vulnerable or exploitable.

The current rules generate informational findings for selected exposures. They do not perform exploit validation.

---

## 6. Web Service Discovery

Implemented in `scanner/web.py`.

The web scanner identifies web services from the service scan results and requests metadata from those endpoints.

It uses Python's standard library HTTP and HTML parsing functionality.

### Request handling

The scanner:

- Sends HTTP GET requests
- Uses a configured request timeout
- Limits response body size
- Handles redirects while restricting redirect destinations to the same host
- Collects response status and headers
- Parses HTML metadata
- Records request errors instead of treating every failed request as a successful observation

The implementation includes limits such as:

| Limit | Value |
|---|---:|
| Request timeout | 5 seconds |
| Maximum response body | 1,000,000 bytes |
| Maximum discovered links | 100 |
| Maximum parsed forms | 50 |

These limits help prevent a single large or slow response from consuming excessive resources.

### HTML metadata extraction

The HTML parser extracts information such as:

- Page title
- Forms
- Form fields
- Links
- Selected technology indicators

Technology indicators are based on response headers such as `Server` and `X-Powered-By`. They are hints, not definitive software fingerprinting.

The scanner collects links from the page but does not implement a general recursive crawler.

### Web observation storage

Web results are stored in the `web_observations` table by `database/web_storage.py`.

The stored data includes:

- Scan run
- Host and port
- Requested and final URL
- HTTP status
- Page title
- Response headers
- Forms
- Links
- Technology indicators
- Truncation information
- Errors
- Observation timestamp

Structured fields are stored as JSON in SQLite.

This allows the dashboard and investigation tools to inspect web observations without repeating the HTTP request.

---

## 7. Active Directory Enumeration

Implemented primarily in `scanner/ad.py`.

The Active Directory scanner connects to LDAP over TLS using LDAPS.

### Connection security

The LDAP connection uses certificate verification:

```text
CERT_REQUIRED
```

A configured CA certificate is used to validate the server certificate.

This means the scanner does not intentionally disable TLS certificate validation to make connections succeed. If the server certificate cannot be validated, the connection may fail.

### Data collected

The scanner retrieves domain information, users, groups, memberships, and password policy information.

User attributes include information such as:

- Account name and display information
- User SID
- Account state
- Primary group ID
- Password-related timestamps
- Last logon timestamp
- `adminCount`
- Service Principal Names

Groups and their direct `member` relationships are also collected.

The scanner returns structured data to the orchestrator. It does not directly write the collected results into the database.

### Primary group membership

Active Directory's `member` attribute does not represent every membership relationship.

A user's primary group is represented through the user's `primaryGroupID` attribute rather than necessarily appearing as a normal group `member` entry.

The scanner resolves primary-group membership using the domain SID and the user's primary group ID.

This prevents the membership analysis from relying only on direct `member` attributes.

### LDAP error handling

The scanner returns a failure result when enumeration cannot complete, rather than treating a failed LDAP request as a successful empty directory.

This distinction matters because an empty result and a failed query mean different things:

- Empty result: the query completed but returned no matching objects.
- Failed query: the system could not reliably collect the requested data.

---

## 8. Active Directory Privilege Analysis

Implemented in `engine/ad_analysis.py` and queried through `database/ad_privilege_queries.py`.

The privilege analysis operates on collected directory data. It does not need to reconnect to the domain controller for every investigation query.

### Membership graph

The analysis treats group membership as a graph.

Conceptually:

```text
User
 |
 +--> Group A
       |
       +--> Group B
             |
             +--> Sensitive Group
```

A membership relationship creates an edge from a member to the group containing it.

The analysis supports:

- Direct group membership
- Nested group membership
- Primary-group membership
- Paths leading to recognized sensitive groups

### Sensitive group identification

The analysis identifies recognized sensitive groups using well-known security identifiers and group properties.

Using SIDs is more reliable than relying only on group names because group names can be changed or localized.

The analysis also considers whether a group is security-enabled.

### Membership paths

The engine traverses membership relationships to find paths from users to sensitive groups.

Traversal is bounded by a maximum depth of 32 to prevent unbounded graph traversal.

The resulting paths explain how a user is connected to a sensitive group, including intermediate groups.

### Important interpretation

A membership path is an observation about directory relationships.

It does not, by itself, prove that the account can exploit a privilege, that a permission is misconfigured, or that an attack is possible in the current environment.

The output is intended to support investigation and prioritization.

---

## 9. Rule-Based Finding Generation

Implemented in `engine/rules.py`.

The rules consume collected inventory and analysis results and produce structured findings.

Current rules include observations related to:

- Domain controller identification
- SMB exposure
- LDAP and LDAPS exposure
- Active Directory user discovery
- Active Directory privilege paths
- Missing web security headers

### Web security headers

The web rules check for headers such as:

- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Strict-Transport-Security

Missing headers generate informational findings.

HSTS is checked in the HTTPS context because it is a transport security policy intended for HTTPS.

### Finding severity

The current rules assign informational severity.

This is intentional in the sense that the current checks primarily report discovered configuration and exposure observations. They do not establish exploitability or calculate a comprehensive risk score.

A finding should therefore be interpreted alongside its evidence and the context of the target.

---

## 10. Database and Persistence

The application uses SQLite, with the database path configured in `database/storage.py`.

The database layer is divided by responsibility.

| File | Responsibility |
|---|---|
| `database/storage.py` | Core inventory, scan runs, findings, snapshots, and metrics |
| `database/ad_storage.py` | Active Directory data persistence |
| `database/web_storage.py` | Web observation persistence |
| `database/ad_queries.py` | Read-only AD investigation queries |
| `database/ad_privilege_queries.py` | Privileged membership and path queries |

### Scan runs

Scan runs provide a unit of history for collection and analysis.

Inventory and findings can be associated with a scan run, allowing the system to compare results across time rather than only displaying the latest scan.

### Finding identity

The database uses stable finding identity so that the same underlying finding can be tracked across scans.

This supports status tracking instead of creating an unrelated finding record every time a scan detects the same condition.

### Finding lifecycle

Findings have an active or resolved status.

During scan reconciliation, the system compares findings observed in the current scan with previously stored findings.

This allows it to identify findings that are:

- Newly added
- Still present
- Resolved
- Reactivated
- Changed
- Unchanged

Reconciliation is scoped to the data that was actually checked. For example, a scan that did not successfully collect Active Directory data should not automatically resolve previous AD findings merely because they were absent from that scan's results.

### Scan snapshots and comparisons

The database stores scan snapshots and metrics to support historical comparisons.

Comparison results include categories such as:

- Added
- Resolved
- Reactivated
- Changed
- Unchanged
- Removed

This makes the database more than a current-state inventory. It can also represent how the observed environment changes over time.

### Transaction handling

The orchestrator persists related scan data within a database transaction.

This reduces the risk of leaving partially updated inventory and findings if persistence fails during a scan.

The scan run is also marked as failed when an exception prevents completion.

---

## 11. Read-Only Investigation Queries

Implemented in `database/ad_queries.py` and related query modules.

The read-query layer provides investigation functions for stored data, including:

- User searches
- Group searches
- Group members
- User group memberships
- Nested membership paths
- Privileged membership paths

Queries support pagination and input validation.

The implementation constrains query limits and search input lengths. This prevents callers from requesting arbitrarily large result sets through the exposed query functions.

These queries operate on stored data. They are distinct from active LDAP enumeration.

That distinction is important for the assistant and MCP interface: an investigation query can retrieve existing evidence without initiating another network scan.

---

## 12. MCP Server

Implemented in `mcp_server.py`.

The project uses FastMCP and exposes its functionality through an MCP server using standard input and output.

The server initializes the database and registers tools for active scanning and read-only investigation.

### Active tools

The active tool set includes functions such as:

- `discover_network`
- `enumerate_services`
- `enumerate_active_directory`
- `run_complete_scan`

These tools can initiate network or directory-service activity.

### Read-only tools

The read-only tools expose stored findings and inventory, including:

- Finding summaries and details
- Finding queries
- Scan history
- Scan comparisons
- Host and service inventory
- AD users and groups
- Group membership information
- Membership paths
- Privileged membership analysis

### Why separate active and read-only tools?

A read-only query and an active scan have different operational effects.

A read-only query retrieves previously collected information. An active scan sends requests to target systems and can take time or generate network traffic.

Separating the two makes the tool interface easier to reason about and allows the assistant to distinguish investigation from collection.

The MCP server is intended to be launched by an MCP-compatible client, which communicates with it over the configured stdio transport.

---

## 13. LLM Assistant and Tool Execution

Implemented in the `llm/` package.

The assistant uses a provider abstraction so that model-specific integration is separated from the main agent logic.

The project includes provider and runtime modules for handling model interactions and tool execution.

### Tool registry

`engine/tool_registry.py` converts MCP tool definitions into tool declarations supported by the configured model providers.

This allows the model to see the available tools and their argument schemas.

### Agent tool flow

The agent's general tool flow is:

1. Receive a user request.
2. Send the request and available tool definitions to the configured model.
3. Receive a model response that may request a tool.
4. Validate the requested tool arguments against the tool schema.
5. Require approval for interactive tool execution.
6. Execute the approved MCP tool.
7. Format the tool result.
8. Return the result to the model for further reasoning or a final response.

Tool results are bounded when formatted for the model, with a maximum result size of 30,000 characters.

### Tool approval

The agent requires an explicit approval response before executing an interactive tool call. The approval check expects the exact confirmation `YES`.

This provides a human approval step between model-generated tool requests and execution.

It is not a replacement for operating the system within an authorized environment, and it does not make every possible tool operation harmless.

### Direct commands

The assistant also supports direct slash commands for common read-only investigations.

Examples include:

```text
/summary
/findings
/history
/hosts
/services
/detail
/compare
/ad-groups
/ad-group-members
/ad-user-groups
/ad-paths
/ad-privileged
```

These commands use the read-only command path rather than requiring the model to interpret every request as a tool call.

This provides a more predictable interface for common database queries.

---

## 14. Streamlit Application

Implemented in `app.py`.

The Streamlit application has two main views:

1. Dashboard
2. AI Assistant

### Dashboard

The dashboard provides scan controls and views for stored assessment data.

It includes:

- Full scan execution
- Host discovery
- Service enumeration
- Active Directory enumeration
- Host and service inventory
- Domain and password policy information
- AD users, groups, and memberships
- Privilege analysis
- Finding filters and details
- Scan history and metrics
- Scan comparison

The dashboard reads persisted data from SQLite, so users can review previously collected information without necessarily running a new scan.

LDAP credentials entered through the AD scan interface are used for the scan and are not intended to be stored as database inventory.

### AI Assistant

The assistant interface supports natural-language investigation and direct commands.

It maintains the agent conversation and pending tool approval state in the Streamlit session.

When the model proposes an MCP tool call, the interface presents the pending action for approval or rejection before execution.

This makes tool execution visible to the user rather than silently running model-proposed actions.

---

## 15. Configuration

Configuration is managed in `settings.py`.

The module loads environment variables from the project's `.env` file and provides settings for:

- Target network
- Scanning host IP
- Domain controller IP
- Domain distinguished name
- LDAP host and port
- LDAP account
- LDAP password
- CA certificate path
- LLM provider and model
- LLM request limits and timeout
- MCP server configuration

The repository includes `.env.example` as a configuration template.

The example values are placeholders and should be replaced with values for the authorized lab environment.

The actual `.env` file should not be committed because it may contain credentials or environment-specific information.

---

## 16. Running the Application

### Install dependencies

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Create a local configuration file from the template:

```bash
cp .env.example .env
```

Edit `.env` with the required environment-specific settings.

### Start the dashboard

```bash
streamlit run app.py
```

### Run a full scan from the CLI

```bash
python main.py
```

The CLI entry point obtains the LDAP password interactively and invokes the full scan workflow.

### Start the MCP server

```bash
python mcp_server.py
```

The MCP server should be launched by an MCP-compatible client configured to communicate with it over stdio.

### Run the test suite

```bash
python -m unittest discover -v
```

The tests cover areas including storage, rules, AD analysis and queries, orchestrator behavior, agent commands, scan snapshots, and web scanning.

---

## 17. Security and Implementation Limitations

The current implementation has several important boundaries.

### Reconnaissance rather than exploitation

The project collects inventory and generates observations. It does not currently provide a general exploitation engine.

### Informational finding severity

Current rules produce informational findings. They should not be interpreted as a complete vulnerability assessment or risk ranking.

### Web scanning scope

The web scanner collects metadata from a page and its same-host links. It is not a full crawler, browser automation engine, or authenticated web application scanner.

### Technology detection

Technology indicators are based on selected HTTP response headers. These headers can be missing, inaccurate, or deliberately modified.

### TLS validation

LDAPS and HTTPS certificate verification is enabled. Environments using self-signed or untrusted certificates need an appropriate CA configuration.

### Active scan effects

Network discovery, service scans, HTTP requests, and LDAP queries are active operations. They should only be performed against systems the operator is authorized to assess.

### SMB

The current rules include detection of SMB port exposure through service inventory. This should not be described as comprehensive SMB protocol enumeration.

### Privilege analysis

Membership paths explain directory relationships. They do not independently validate access control, effective permissions, or exploitability.

---

## 18. Repository Structure

```text
red-team-agent/
├── app.py
├── main.py
├── mcp_server.py
├── settings.py
├── requirements.txt
├── .env.example
│
├── scanner/
│   ├── network.py
│   ├── nmap.py
│   ├── ldap.py
│   ├── ad.py
│   ├── smb.py
│   └── web.py
│
├── engine/
│   ├── orchestrator.py
│   ├── rules.py
│   ├── ad_analysis.py
│   └── tool_registry.py
│
├── database/
│   ├── storage.py
│   ├── ad_storage.py
│   ├── ad_queries.py
│   ├── ad_privilege_queries.py
│   └── web_storage.py
│
├── llm/
│   ├── agent.py
│   ├── providers.py
│   └── runtime.py
│
└── tests/
```

This documentation describes the current implementation and its observed behavior. It should be updated when new scanners, analysis rules, database behavior, or tool execution paths are added.
