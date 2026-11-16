import sqlite3
from collections import defaultdict
from contextlib import closing

from database.storage import DB_PATH
from engine.ad_analysis import (
    analyze_privileged_memberships,
    get_sensitive_groups,
)


def _build_privileged_membership_result(sensitive_groups, paths):
    """Build a structured result from SID-classified groups and user paths."""

    grouped_paths = defaultdict(list)

    for path in paths:
        group_dn = path.get("target_group_dn")
        if group_dn:
            grouped_paths[group_dn].append(path)

    groups = []
    all_users = set()
    total_paths = 0

    for group_dn, group in sorted(
        sensitive_groups.items(),
        key=lambda item: item[1].get("name", "").casefold(),
    ):
        member_paths = grouped_paths.get(group_dn, [])
        members_by_dn = {}

        for path in member_paths:
            user_dn = path.get("source_dn")
            if not user_dn:
                continue

            member = members_by_dn.setdefault(
                user_dn,
                {
                    "dn": user_dn,
                    "sam_account_name": path.get("sam_account_name"),
                    "source_sid": path.get("source_sid"),
                    "relationship": "NESTED",
                    "paths": [],
                },
            )

            if path.get("relationship") == "DIRECT":
                member["relationship"] = "DIRECT"

            member["paths"].append({
                "depth": path.get("depth"),
                "path": path.get("path", []),
                "membership_types": path.get("membership_types", []),
            })

        members = sorted(
            members_by_dn.values(),
            key=lambda item: (
                item.get("sam_account_name") or ""
            ).casefold(),
        )

        for member in members:
            all_users.add(member["dn"])

        group_paths = sum(
            len(member["paths"]) for member in members
        )
        total_paths += group_paths

        groups.append({
            "dn": group_dn,
            "name": group.get("name"),
            "sid": group.get("sid"),
            "category": group.get("category"),
            "user_count": len(members),
            "path_count": group_paths,
            "members": members,
        })

    if not groups:
        message = (
            "No recognised SID-based sensitive groups were found "
            "in the stored AD inventory."
        )
    elif not all_users:
        message = (
            "Recognised sensitive groups exist, but no user membership "
            "paths to those groups were found in the stored inventory."
        )
    else:
        message = (
            f"Found {len(all_users)} users with membership paths to "
            f"{len(groups)} recognised sensitive groups."
        )

    return {
        "message": message,
        "sensitive_group_count": len(groups),
        "user_count": len(all_users),
        "membership_path_count": total_paths,
        "groups": groups,
    }


def query_ad_privileged_memberships():
    """
    Return users with direct or nested membership paths to recognised
    sensitive AD groups.

    Classification is performed by the existing SID-based AD analysis.
    This function reads the stored SQLite inventory only.
    """

    with closing(sqlite3.connect(DB_PATH)) as conn:
        domain_row = conn.execute("""
            SELECT object_sid
            FROM ad_domains
            ORDER BY last_seen DESC
            LIMIT 1
        """).fetchone()

        if not domain_row or not domain_row[0]:
            raise RuntimeError(
                "No stored AD domain SID was found. "
                "Run an AD collection first."
            )

        domain_sid = domain_row[0]

        sensitive_groups = get_sensitive_groups(
            conn,
            domain_sid,
        )

        paths = analyze_privileged_memberships(
            conn=conn,
            domain_sid=domain_sid,
        )

        return _build_privileged_membership_result(
            sensitive_groups,
            paths,
        )
