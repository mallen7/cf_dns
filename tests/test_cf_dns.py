import argparse
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import cf_dns


class FakeClient:
    def __init__(self, records=None):
        self.existing = records or []
        self.requests = []

    def zone_id(self, domain):
        self.domain = domain
        return "zone-id"

    def records(self, zone_id, *, name=None, record_type=None):
        return [
            record
            for record in self.existing
            if (name is None or record["name"] == name)
            and (record_type is None or record["type"] == record_type)
        ]

    def request(self, method, path, *, query=None, body=None):
        self.requests.append((method, path, body))
        result = dict(body or {})
        result["id"] = "record-id"
        return {"success": True, "result": result}


class CfDnsTests(unittest.TestCase):
    def test_record_name_normalizes_relative_root_and_fqdn(self):
        self.assertEqual(cf_dns.record_name("Example.COM.", "@"), "example.com")
        self.assertEqual(cf_dns.record_name("example.com", "www"), "www.example.com")
        self.assertEqual(
            cf_dns.record_name("example.com", "api.example.com."), "api.example.com"
        )

    def test_set_creates_record(self):
        client = FakeClient()
        args = argparse.Namespace(
            domain="example.com",
            subdomain="www",
            target="192.0.2.10",
            record_type="A",
            proxied=True,
            ttl=1,
            dry_run=False,
            json=True,
        )
        with redirect_stdout(io.StringIO()):
            cf_dns.cmd_set(args, client)
        method, path, body = client.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(path, "/zones/zone-id/dns_records")
        self.assertEqual(body["name"], "www.example.com")
        self.assertTrue(body["proxied"])

    def test_set_updates_existing_record(self):
        client = FakeClient(
            [
                {
                    "id": "old-id",
                    "type": "CNAME",
                    "name": "app.example.com",
                    "content": "old.example.net",
                }
            ]
        )
        args = argparse.Namespace(
            domain="example.com",
            subdomain="app",
            target="new.example.net",
            record_type="CNAME",
            proxied=False,
            ttl=1,
            dry_run=False,
            json=True,
        )
        with redirect_stdout(io.StringIO()):
            cf_dns.cmd_set(args, client)
        self.assertEqual(client.requests[0][0], "PATCH")
        self.assertIn("/old-id", client.requests[0][1])

    def test_delete_requires_confirmation(self):
        client = FakeClient(
            [
                {
                    "id": "record-id",
                    "type": "A",
                    "name": "www.example.com",
                    "content": "192.0.2.10",
                }
            ]
        )
        args = argparse.Namespace(
            domain="example.com",
            subdomain="www",
            record_type="A",
            dry_run=False,
            yes=False,
            json=False,
        )
        with self.assertRaisesRegex(cf_dns.CfDnsError, "--yes"):
            cf_dns.cmd_delete(args, client)

    def test_dry_run_does_not_write(self):
        client = FakeClient()
        args = argparse.Namespace(
            domain="example.com",
            subdomain="@",
            target="192.0.2.10",
            record_type="A",
            proxied=False,
            ttl=1,
            dry_run=True,
            json=True,
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            cf_dns.cmd_set(args, client)
        self.assertEqual(client.requests, [])
        self.assertEqual(json.loads(stdout.getvalue())["action"], "create")

    def test_proxy_rejected_for_unsupported_type(self):
        client = FakeClient()
        args = argparse.Namespace(
            domain="example.com",
            subdomain="@",
            target="mail.example.com",
            record_type="MX",
            proxied=True,
            ttl=1,
            dry_run=False,
            json=False,
        )
        with self.assertRaisesRegex(cf_dns.CfDnsError, "not supported"):
            cf_dns.cmd_set(args, client)

    @patch.dict(os.environ, {}, clear=True)
    def test_token_is_required(self):
        with tempfile.TemporaryDirectory() as directory:
            os.environ["CF_DNS_CONFIG"] = os.path.join(directory, "profiles.json")
            with self.assertRaisesRegex(cf_dns.CfDnsError, "profile add"):
                cf_dns.get_client()

    def test_profile_add_creates_secure_config_and_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config", "profiles.json")
            args = argparse.Namespace(
                name="personal",
                token="secret-token",
                token_stdin=False,
                from_env=False,
                default=False,
                force=False,
                api_base=cf_dns.API_BASE,
                json=True,
            )
            with patch.dict(os.environ, {"CF_DNS_CONFIG": path}, clear=False):
                with redirect_stdout(io.StringIO()):
                    cf_dns.cmd_profile_add(args)
                config = cf_dns.load_config()

            self.assertEqual(config["default_profile"], "personal")
            self.assertEqual(config["profiles"]["personal"]["token"], "secret-token")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)

    def test_explicit_profile_overrides_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "profiles.json")
            config = {
                "version": 1,
                "default_profile": "personal",
                "profiles": {
                    "personal": {"token": "personal-token"},
                    "work": {"token": "work-token"},
                },
            }
            with patch.dict(os.environ, {"CF_DNS_CONFIG": path}, clear=False):
                cf_dns.save_config(config)
                self.assertEqual(cf_dns.get_client().token, "personal-token")
                self.assertEqual(cf_dns.get_client("work").token, "work-token")

    def test_profile_list_does_not_output_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "profiles.json")
            config = {
                "version": 1,
                "default_profile": "personal",
                "profiles": {"personal": {"token": "must-not-be-shown"}},
            }
            args = argparse.Namespace(json=True)
            stdout = io.StringIO()
            with patch.dict(os.environ, {"CF_DNS_CONFIG": path}, clear=False):
                cf_dns.save_config(config)
                with redirect_stdout(stdout):
                    cf_dns.cmd_profile_list(args)
            self.assertNotIn("must-not-be-shown", stdout.getvalue())
            self.assertIn("personal", stdout.getvalue())

    def test_profile_add_refuses_replacement_without_force(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "profiles.json")
            config = {
                "version": 1,
                "default_profile": "work",
                "profiles": {"work": {"token": "old-token"}},
            }
            args = argparse.Namespace(
                name="work",
                token="new-token",
                token_stdin=False,
                from_env=False,
                default=False,
                force=False,
                api_base=cf_dns.API_BASE,
                json=False,
            )
            with patch.dict(os.environ, {"CF_DNS_CONFIG": path}, clear=False):
                cf_dns.save_config(config)
                with self.assertRaisesRegex(cf_dns.CfDnsError, "--force"):
                    cf_dns.cmd_profile_add(args)

    def test_top_level_help_is_comprehensive(self):
        help_text = cf_dns.build_parser().format_help()
        self.assertIn("Profile selection order:", help_text)
        self.assertIn("cf_dns profiles", help_text)
        self.assertIn("cf_dns COMMAND --help", help_text)
        self.assertIn("--dry-run", help_text)
        self.assertIn("DNS COMMANDS", help_text)
        self.assertIn("PROFILE COMMANDS", help_text)
        self.assertIn("ENVIRONMENT VARIABLES", help_text)
        self.assertIn("SAFETY", help_text)
        self.assertIn("cf_dns set DOMAIN SUBDOMAIN TARGET", help_text)
        self.assertIn("cf_dns delete DOMAIN SUBDOMAIN", help_text)

    def test_profiles_alias_lists_profiles_without_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "profiles.json")
            config = {
                "version": 1,
                "default_profile": "DataForge",
                "profiles": {"DataForge": {"token": "must-not-be-shown"}},
            }
            stdout = io.StringIO()
            with patch.dict(os.environ, {"CF_DNS_CONFIG": path}, clear=False):
                cf_dns.save_config(config)
                with redirect_stdout(stdout):
                    result = cf_dns.main(["profiles"])
            self.assertEqual(result, 0)
            self.assertEqual(stdout.getvalue().strip(), "* DataForge")
            self.assertNotIn("must-not-be-shown", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
