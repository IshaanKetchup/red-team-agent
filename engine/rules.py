
from settings import DOMAIN_LABEL

from urllib.parse import urlparse

from scanner.web import SECURITY_HEADERS

def _normalise_identity(value):
    return " ".join(str(value or "").strip().casefold().split())


def _user_identity(user):
    sid = user.get("objectSid") or user.get("object_sid")
    sam = user.get("sAMAccountName") or user.get("sam_account_name")

    if sid:
        return f"user:{sid}"

    if sam:
        return f"user:sam:{_normalise_identity(sam)}"

    return None


def _host_finding(rule, host, evidence):
    """Build a finding with the canonical host-level identity."""

    return {
        "rule": rule,
        "severity": "INFO",
        "host": host,
        "finding_key": "host",
        "evidence": evidence,
    }


def _tcp_host_ports(services):
    """Return TCP ports grouped by host, ignoring duplicate observations."""

    host_ports = {}

    for service in services:
        if str(service.get("protocol", "")).casefold() != "tcp":
            continue

        host = service.get("host_ip")
        port = service.get("port")

        if host is None or port is None:
            continue

        try:
            port = int(port)
        except (TypeError, ValueError):
            continue

        host_ports.setdefault(host, set()).add(port)

    return host_ports


def detect_domain_controllers(services):
    """Identify hosts exposing both Kerberos and LDAP."""

    findings = []

    for host, ports in _tcp_host_ports(services).items():
        if 88 in ports and 389 in ports:
            findings.append(_host_finding(
                "DOMAIN_CONTROLLER",
                host,
                "TCP ports 88 and 389 are open",
            ))

    return findings


def detect_smb_exposure(services):
    """Identify hosts exposing SMB."""

    hosts = set()

    for service in services:
        if str(service.get("protocol", "")).casefold() != "tcp":
            continue

        try:
            port = int(service.get("port"))
        except (TypeError, ValueError):
            continue

        host = service.get("host_ip")

        if host is not None and port == 445:
            hosts.add(host)

    return [
        _host_finding(
            "SMB_EXPOSURE",
            host,
            "TCP port 445 is open",
        )
        for host in sorted(hosts)
    ]


def detect_ldap_exposure(services):
    """Identify LDAP and LDAPS exposure."""

    findings = []

    for host, ports in _tcp_host_ports(services).items():
        if 389 in ports:
            findings.append(_host_finding(
                "LDAP_EXPOSURE",
                host,
                "TCP port 389 is open; assess encryption "
                "and LDAP signing requirements",
            ))

        if 636 in ports:
            findings.append(_host_finding(
                "LDAPS_EXPOSURE",
                host,
                "TCP port 636 is open",
            ))

    return findings


def detect_ad_users(users):
    """Report domain accounts discovered during the current run."""

    findings_by_identity = {}

    for user in users:
        sam = user.get("sAMAccountName") or user.get("sam_account_name")
        identity = _user_identity(user)

        if not sam or not identity:
            continue

        legacy_key = f"legacy:user:{_normalise_identity(sam)}"

        findings_by_identity.setdefault(identity, {
            "rule": "AD_USER_DISCOVERED",
            "severity": "INFO",
            "host": DOMAIN_LABEL,
            "finding_key": identity,
            "legacy_key": legacy_key,
            "evidence": f"Account discovered: {sam}",
        })

    return list(findings_by_identity.values())


def detect_ad_privilege_paths(analysis):
    """
    Report users with direct or nested paths to sensitive groups.

    Membership is an observation, not proof of misconfiguration.
    """

    findings_by_identity = {}

    if not analysis:
        return []

    for item in analysis.get("paths", []):
        sam = item.get("sam_account_name") or "UNKNOWN"
        group_name = item.get("target_group") or "Unknown group"
        category = item.get("category") or "UNKNOWN"
        relationship = item.get("relationship") or "UNKNOWN"
        path = item.get("path") or []

        source_sid = item.get("source_sid")
        target_sid = item.get("target_group_sid")

        if source_sid and target_sid:
            finding_key = (
                f"user:{source_sid}"
                f"|group:{target_sid}"
                f"|relationship:{relationship}"
            )
        else:
            finding_key = (
                f"privilege:user:{_normalise_identity(sam)}"
                f"|group:{_normalise_identity(group_name)}"
                f"|relationship:{relationship}"
            )

        # Multiple equivalent paths should not inflate finding counts.
        if finding_key in findings_by_identity:
            continue

        legacy_key = (
            f"legacy:priv:{_normalise_identity(sam)}"
            f":{_normalise_identity(group_name)}"
            f":{relationship.casefold()}"
        )

        path_text = " -> ".join(str(part) for part in path)

        evidence = (
            f"Account {sam} has {relationship.lower()} membership path "
            f"to {group_name} ({category}). Path: {path_text}. "
            "Review whether this access is required and authorised."
        )

        findings_by_identity[finding_key] = {
            "rule": "AD_PRIVILEGED_MEMBERSHIP",
            "severity": "INFO",
            "host": DOMAIN_LABEL,
            "finding_key": finding_key,
            "legacy_key": legacy_key,
            "evidence": evidence,
        }

    return list(findings_by_identity.values())

def detect_web_security_headers(observations):
    """Report common missing HTTP security headers."""

    findings = []

    for item in observations or []:
        if item.get("error") or item.get("status_code") is None:
            continue

        host = item["host_ip"]
        port = int(item["port"])
        headers = {
            str(key).casefold(): str(value)
            for key, value in item.get("headers", {}).items()
        }

        required = dict(SECURITY_HEADERS)

        if urlparse(item.get("final_url", "")).scheme == "https":
            required["strict-transport-security"] = (
                "Missing Strict-Transport-Security"
            )

        for header, description in required.items():
            if headers.get(header, "").strip():
                continue

            findings.append({
                "rule": "WEB_SECURITY_HEADER_MISSING",
                "severity": "INFO",
                "host": host,
                "finding_key": f"web:{port}:{header}",
                "evidence": (
                    f"{description} on "
                    f"{item.get('final_url') or item.get('url')}. "
                    f"HTTP port: {port}. "
                    "Review whether this header is appropriate "
                    "for the application."
                ),
            })

    return findings

def run_all_rules(services,users=None,ad_analysis=None,web_observations=None):
    """Run detection rules against current-run observations."""

    findings = []

    findings.extend(detect_domain_controllers(services))
    findings.extend(detect_smb_exposure(services))
    findings.extend(detect_ldap_exposure(services))

    if users is not None:
        findings.extend(detect_ad_users(users))

    if ad_analysis is not None:
        findings.extend(detect_ad_privilege_paths(ad_analysis))

    findings.extend(
        detect_web_security_headers(web_observations)
    )
    return findings
