import unittest

from database.ad_privilege_queries import (
    _build_privileged_membership_result,
)


class TestADPrivilegeQueries(unittest.TestCase):

    def test_returns_sensitive_groups_and_direct_members(self):
        sensitive_groups = {
            "CN=Domain Admins,DC=lab,DC=local": {
                "dn": "CN=Domain Admins,DC=lab,DC=local",
                "name": "Domain Admins",
                "sid": "S-1-5-21-111-222-333-512",
                "category": "DOMAIN_ADMIN",
            }
        }

        paths = [
            {
                "source_dn": "CN=Alice,CN=Users,DC=lab,DC=local",
                "source_sid": "S-1-5-21-111-222-333-1101",
                "sam_account_name": "alice",
                "target_group_dn": "CN=Domain Admins,DC=lab,DC=local",
                "target_group": "Domain Admins",
                "category": "DOMAIN_ADMIN",
                "depth": 1,
                "relationship": "DIRECT",
                "path": [
                    "CN=Alice,CN=Users,DC=lab,DC=local",
                    "CN=Domain Admins,DC=lab,DC=local",
                ],
                "membership_types": ["DIRECT"],
            }
        ]

        result = _build_privileged_membership_result(
            sensitive_groups,
            paths,
        )

        self.assertEqual(result["sensitive_group_count"], 1)
        self.assertEqual(result["user_count"], 1)
        self.assertEqual(result["membership_path_count"], 1)

        group = result["groups"][0]
        self.assertEqual(group["name"], "Domain Admins")
        self.assertEqual(group["user_count"], 1)
        self.assertEqual(
            group["members"][0]["sam_account_name"],
            "alice",
        )
        self.assertEqual(
            group["members"][0]["relationship"],
            "DIRECT",
        )

    def test_returns_nested_members(self):
        sensitive_groups = {
            "domain-admins": {
                "dn": "domain-admins",
                "name": "Domain Admins",
                "sid": "S-1-5-21-111-222-333-512",
                "category": "DOMAIN_ADMIN",
            }
        }

        paths = [
            {
                "source_dn": "alice",
                "sam_account_name": "alice",
                "target_group_dn": "domain-admins",
                "depth": 2,
                "relationship": "NESTED",
                "path": ["alice", "helpdesk", "domain-admins"],
                "membership_types": ["DIRECT", "DIRECT"],
            }
        ]

        result = _build_privileged_membership_result(
            sensitive_groups,
            paths,
        )

        member = result["groups"][0]["members"][0]
        self.assertEqual(member["relationship"], "NESTED")
        self.assertEqual(member["paths"][0]["depth"], 2)

    def test_deduplicates_users_but_preserves_multiple_paths(self):
        sensitive_groups = {
            "domain-admins": {
                "dn": "domain-admins",
                "name": "Domain Admins",
                "sid": "S-1-5-21-111-222-333-512",
                "category": "DOMAIN_ADMIN",
            }
        }

        paths = [
            {
                "source_dn": "alice",
                "sam_account_name": "alice",
                "target_group_dn": "domain-admins",
                "depth": 1,
                "relationship": "DIRECT",
                "path": ["alice", "domain-admins"],
                "membership_types": ["DIRECT"],
            },
            {
                "source_dn": "alice",
                "sam_account_name": "alice",
                "target_group_dn": "domain-admins",
                "depth": 2,
                "relationship": "NESTED",
                "path": ["alice", "helpdesk", "domain-admins"],
                "membership_types": ["DIRECT", "DIRECT"],
            },
        ]

        result = _build_privileged_membership_result(
            sensitive_groups,
            paths,
        )

        self.assertEqual(result["user_count"], 1)
        self.assertEqual(result["membership_path_count"], 2)
        self.assertEqual(result["groups"][0]["user_count"], 1)
        self.assertEqual(
            len(result["groups"][0]["members"][0]["paths"]),
            2,
        )

    def test_distinguishes_groups_with_no_user_members(self):
        sensitive_groups = {
            "domain-admins": {
                "dn": "domain-admins",
                "name": "Domain Admins",
                "sid": "S-1-5-21-111-222-333-512",
                "category": "DOMAIN_ADMIN",
            }
        }

        result = _build_privileged_membership_result(
            sensitive_groups,
            [],
        )

        self.assertEqual(result["sensitive_group_count"], 1)
        self.assertEqual(result["user_count"], 0)
        self.assertEqual(result["groups"][0]["user_count"], 0)
        self.assertIn(
            "no user membership paths",
            result["message"],
        )

    def test_distinguishes_no_recognised_groups(self):
        result = _build_privileged_membership_result({}, [])

        self.assertEqual(result["sensitive_group_count"], 0)
        self.assertEqual(result["user_count"], 0)
        self.assertIn(
            "No recognised SID-based sensitive groups",
            result["message"],
        )


if __name__ == "__main__":
    unittest.main()
