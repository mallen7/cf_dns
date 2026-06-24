#!/usr/bin/env python3
"""Small, dependency-free Cloudflare DNS CLI."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


API_BASE = "https://api.cloudflare.com/client/v4"
PROXY_TYPES = {"A", "AAAA", "CNAME"}
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HELP_FORMATTER = argparse.RawDescriptionHelpFormatter

MAIN_HELP = """\
Manage Cloudflare DNS records across one or more named Cloudflare profiles.

Profiles securely store API tokens in ~/.config/cf_dns/profiles.json. The first
profile added becomes the default. Select another profile with --profile or
CF_DNS_PROFILE.

GLOBAL OPTIONS
  --profile NAME    Use a named Cloudflare profile.
  --json            Emit machine-readable JSON.
  --dry-run         Preview DNS writes without applying them.
  -h, --help        Show help.

  Global options must appear before the command.

DNS COMMANDS
  cf_dns list DOMAIN [--subdomain NAME] [--type TYPE]
      List all records in a zone. Optionally filter by subdomain and type.

  cf_dns get DOMAIN SUBDOMAIN [--type TYPE]
      Get one matching record. Use TYPE when more than one record may match.
      SUBDOMAIN may be a relative name, "@", or a fully-qualified name.

  cf_dns set DOMAIN SUBDOMAIN TARGET [--type TYPE] [--proxied | --dns-only]
             [--ttl SECONDS]
      Idempotently create or update one unique record.
      TYPE defaults to A. Proxy mode defaults to DNS-only. TTL defaults to 1,
      which means automatic. Cloudflare proxying is supported for A, AAAA,
      and CNAME records.

  cf_dns delete DOMAIN SUBDOMAIN [--type TYPE] [--yes]
      Delete one matching record. A real deletion requires --yes. Use the
      global --dry-run option to preview deletion.

PROFILE COMMANDS
  cf_dns profiles
  cf_dns profile list
      List configured profiles without exposing API tokens. The default
      profile is marked with "*". Add global --json for machine-readable output.

  cf_dns profile add NAME [--default] [--force]
             [--token TOKEN | --token-stdin | --from-env]
      Store a Cloudflare API token under a friendly name. With no token option,
      securely prompt for the token. --force replaces an existing profile.
      --token may expose the token in shell history; prefer the secure prompt.

  cf_dns profile default NAME
      Set the default profile.

  cf_dns profile remove NAME
      Remove a stored profile and token.

Profile selection order:
  1. --profile NAME
  2. CF_DNS_PROFILE
  3. configured default profile
  4. CLOUDFLARE_API_TOKEN or CF_API_TOKEN

ENVIRONMENT VARIABLES
  CF_DNS_PROFILE          Profile used when --profile is absent.
  CF_DNS_CONFIG           Override the profile config file path.
  XDG_CONFIG_HOME         Base config directory when CF_DNS_CONFIG is absent.
  CLOUDFLARE_API_TOKEN    Direct token fallback or source for --from-env.
  CF_API_TOKEN            Alternate direct token fallback.
  CLOUDFLARE_API_BASE     Override the API URL for direct environment tokens.

SAFETY
  Profiles are stored with file mode 600 in a directory with mode 700.
  Profile-list commands never display tokens. Delete requires --yes.
  Set refuses to choose when multiple records match the same name and type.

EXAMPLES
  cf_dns profile add DataForge
  cf_dns profiles
  cf_dns --profile DataForge list example.com
  cf_dns --json list example.com --type A
  cf_dns get example.com www --type A
  cf_dns set example.com www 192.0.2.10 --type A --proxied
  cf_dns --dry-run set example.com app origin.example.net --type CNAME
  cf_dns --dry-run delete example.com www --type A
  cf_dns delete example.com www --type A --yes

Command-specific help is also available with "cf_dns COMMAND --help".
"""


class CfDnsError(Exception):
    pass


class CloudflareClient:
    def __init__(self, token: str, api_base: str = API_BASE) -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.api_base}{path}"
        if query:
            query = {key: value for key, value in query.items() if value is not None}
            url += "?" + urllib.parse.urlencode(query)

        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "User-Agent": "cf_dns/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                payload = json.load(exc)
                detail = api_error(payload)
            except Exception:
                detail = exc.reason
            raise CfDnsError(f"Cloudflare API returned HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise CfDnsError(f"Could not reach Cloudflare API: {exc.reason}") from exc

        if not payload.get("success"):
            raise CfDnsError(api_error(payload))
        return payload

    def zone_id(self, domain: str) -> str:
        payload = self.request("GET", "/zones", query={"name": domain})
        zones = payload["result"]
        if not zones:
            raise CfDnsError(f"No Cloudflare zone found for {domain}")
        return zones[0]["id"]

    def records(
        self, zone_id: str, *, name: str | None = None, record_type: str | None = None
    ) -> list[dict[str, Any]]:
        page = 1
        records: list[dict[str, Any]] = []
        while True:
            payload = self.request(
                "GET",
                f"/zones/{zone_id}/dns_records",
                query={
                    "name": name,
                    "type": record_type,
                    "page": page,
                    "per_page": 100,
                },
            )
            records.extend(payload["result"])
            info = payload.get("result_info", {})
            if page >= info.get("total_pages", 1):
                return records
            page += 1


def api_error(payload: dict[str, Any]) -> str:
    errors = payload.get("errors") or []
    messages = [str(error.get("message", error)) for error in errors]
    return "; ".join(messages) or "Unknown Cloudflare API error"


def normalize_domain(domain: str) -> str:
    return domain.strip().rstrip(".").lower()


def record_name(domain: str, subdomain: str) -> str:
    domain = normalize_domain(domain)
    subdomain = subdomain.strip().rstrip(".").lower()
    if subdomain in {"", "@"}:
        return domain
    if subdomain == domain or subdomain.endswith(f".{domain}"):
        return subdomain
    return f"{subdomain}.{domain}"


def display_record(record: dict[str, Any]) -> str:
    proxied = record.get("proxied")
    proxy_text = "proxied" if proxied else "DNS-only"
    return (
        f"{record['type']:<6} {record['name']:<40} "
        f"{record['content']:<40} {proxy_text}"
    )


def output(value: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, indent=2, sort_keys=True))
    elif isinstance(value, list):
        for item in value:
            print(display_record(item))
    elif isinstance(value, dict) and {"type", "name", "content"} <= value.keys():
        print(display_record(value))
    else:
        print(value)


def config_path() -> str:
    config_home = os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config"))
    return os.environ.get(
        "CF_DNS_CONFIG",
        os.path.join(config_home, "cf_dns", "profiles.json"),
    )


def load_config() -> dict[str, Any]:
    path = config_path()
    if not os.path.exists(path):
        return {"version": 1, "default_profile": None, "profiles": {}}
    try:
        with open(path, encoding="utf-8") as config_file:
            config = json.load(config_file)
    except (OSError, json.JSONDecodeError) as exc:
        raise CfDnsError(f"Could not read profile config {path}: {exc}") from exc
    if not isinstance(config.get("profiles"), dict):
        raise CfDnsError(f"Invalid profile config {path}")
    return config


def save_config(config: dict[str, Any]) -> None:
    path = config_path()
    directory = os.path.dirname(path)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        temporary = f"{path}.tmp.{os.getpid()}"
        with open(temporary, "w", encoding="utf-8") as config_file:
            json.dump(config, config_file, indent=2, sort_keys=True)
            config_file.write("\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except OSError as exc:
        raise CfDnsError(f"Could not write profile config {path}: {exc}") from exc


def profile_token(args: argparse.Namespace) -> str:
    if args.token:
        return args.token
    if args.token_stdin:
        token = sys.stdin.readline().strip()
    elif args.from_env:
        token = os.environ.get("CLOUDFLARE_API_TOKEN") or os.environ.get("CF_API_TOKEN") or ""
    elif sys.stdin.isatty():
        token = getpass.getpass("Cloudflare API token: ").strip()
    else:
        raise CfDnsError(
            "No interactive terminal available; use --token-stdin, --from-env, or --token"
        )
    if not token:
        raise CfDnsError("Cloudflare API token cannot be empty")
    return token


def get_client(profile: str | None = None) -> CloudflareClient:
    selected = profile or os.environ.get("CF_DNS_PROFILE")
    config = load_config()
    if selected:
        profile_config = config["profiles"].get(selected)
        if not profile_config:
            raise CfDnsError(f"Cloudflare profile not found: {selected}")
        return CloudflareClient(
            profile_config["token"], profile_config.get("api_base", API_BASE)
        )

    default_profile = config.get("default_profile")
    if default_profile:
        profile_config = config["profiles"].get(default_profile)
        if not profile_config:
            raise CfDnsError(f"Default Cloudflare profile not found: {default_profile}")
        return CloudflareClient(
            profile_config["token"], profile_config.get("api_base", API_BASE)
        )

    token = os.environ.get("CLOUDFLARE_API_TOKEN") or os.environ.get("CF_API_TOKEN")
    if not token:
        raise CfDnsError(
            "Add a profile with 'cf_dns profile add NAME', select one with --profile, "
            "or set CLOUDFLARE_API_TOKEN"
        )
    return CloudflareClient(token, os.environ.get("CLOUDFLARE_API_BASE", API_BASE))


def resolve_records(
    client: CloudflareClient, domain: str, subdomain: str | None, record_type: str | None
) -> tuple[str, list[dict[str, Any]]]:
    domain = normalize_domain(domain)
    zone_id = client.zone_id(domain)
    name = record_name(domain, subdomain) if subdomain is not None else None
    return zone_id, client.records(zone_id, name=name, record_type=record_type)


def cmd_list(args: argparse.Namespace, client: CloudflareClient) -> None:
    _, records = resolve_records(client, args.domain, args.subdomain, args.record_type)
    output(records, args.json)


def cmd_get(args: argparse.Namespace, client: CloudflareClient) -> None:
    _, records = resolve_records(client, args.domain, args.subdomain, args.record_type)
    if not records:
        raise CfDnsError("Record not found")
    if len(records) > 1:
        raise CfDnsError("Multiple records matched; add --type to select one")
    output(records[0], args.json)


def cmd_set(args: argparse.Namespace, client: CloudflareClient) -> None:
    domain = normalize_domain(args.domain)
    name = record_name(domain, args.subdomain)
    record_type = args.record_type.upper()
    if args.proxied and record_type not in PROXY_TYPES:
        raise CfDnsError(f"Cloudflare proxying is not supported for {record_type} records")

    zone_id = client.zone_id(domain)
    matches = client.records(zone_id, name=name, record_type=record_type)
    if len(matches) > 1:
        raise CfDnsError(
            f"Multiple {record_type} records already exist for {name}; refusing to choose one"
        )

    body = {
        "type": record_type,
        "name": name,
        "content": args.target,
        "proxied": args.proxied,
        "ttl": args.ttl,
    }
    if args.dry_run:
        action = "update" if matches else "create"
        output({"action": action, "record": body}, args.json)
        return

    if matches:
        record_id = matches[0]["id"]
        payload = client.request(
            "PATCH", f"/zones/{zone_id}/dns_records/{record_id}", body=body
        )
    else:
        payload = client.request("POST", f"/zones/{zone_id}/dns_records", body=body)
    output(payload["result"], args.json)


def cmd_delete(args: argparse.Namespace, client: CloudflareClient) -> None:
    zone_id, records = resolve_records(client, args.domain, args.subdomain, args.record_type)
    if not records:
        raise CfDnsError("Record not found")
    if len(records) > 1:
        raise CfDnsError("Multiple records matched; add --type to select one")

    record = records[0]
    if args.dry_run:
        output({"action": "delete", "record": record}, args.json)
        return
    if not args.yes:
        raise CfDnsError(
            f"Refusing to delete {record['type']} {record['name']} without --yes"
        )
    client.request("DELETE", f"/zones/{zone_id}/dns_records/{record['id']}")
    output({"deleted": record}, args.json)


def cmd_profile_add(args: argparse.Namespace) -> None:
    if not PROFILE_NAME_RE.fullmatch(args.name):
        raise CfDnsError(
            "Profile names must start with a letter or number and contain only "
            "letters, numbers, dots, underscores, or hyphens"
        )
    config = load_config()
    exists = args.name in config["profiles"]
    if exists and not args.force:
        raise CfDnsError(f"Profile already exists: {args.name}; use --force to replace it")
    config["profiles"][args.name] = {
        "token": profile_token(args),
        "api_base": args.api_base.rstrip("/"),
    }
    if args.default or not config.get("default_profile"):
        config["default_profile"] = args.name
    save_config(config)
    result = {
        "profile": args.name,
        "default": config["default_profile"] == args.name,
        "replaced": exists,
    }
    if args.json:
        output(result, True)
    else:
        action = "Replaced" if exists else "Added"
        default = " (default)" if result["default"] else ""
        print(f"{action} profile {args.name}{default}")


def cmd_profile_list(args: argparse.Namespace) -> None:
    config = load_config()
    profiles = [
        {"name": name, "default": name == config.get("default_profile")}
        for name in sorted(config["profiles"])
    ]
    if args.json:
        output(profiles, True)
        return
    for profile in profiles:
        marker = "*" if profile["default"] else " "
        print(f"{marker} {profile['name']}")


def cmd_profile_default(args: argparse.Namespace) -> None:
    config = load_config()
    if args.name not in config["profiles"]:
        raise CfDnsError(f"Cloudflare profile not found: {args.name}")
    config["default_profile"] = args.name
    save_config(config)
    if args.json:
        output({"default_profile": args.name}, True)
    else:
        print(f"Default profile: {args.name}")


def cmd_profile_remove(args: argparse.Namespace) -> None:
    config = load_config()
    if args.name not in config["profiles"]:
        raise CfDnsError(f"Cloudflare profile not found: {args.name}")
    del config["profiles"][args.name]
    if config.get("default_profile") == args.name:
        config["default_profile"] = sorted(config["profiles"])[0] if config["profiles"] else None
    save_config(config)
    result = {"removed": args.name, "default_profile": config["default_profile"]}
    if args.json:
        output(result, True)
    else:
        print(f"Removed profile {args.name}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cf_dns",
        description=MAIN_HELP,
        formatter_class=HELP_FORMATTER,
    )
    parser.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON (global option)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="show DNS writes without applying them (global option)",
    )
    parser.add_argument(
        "--profile",
        metavar="NAME",
        help="use a named Cloudflare profile (or set CF_DNS_PROFILE)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser(
        "list",
        help="list DNS records in a zone",
        description="List DNS records in a Cloudflare zone, optionally filtered by name or type.",
        epilog="""\
Examples:
  cf_dns list example.com
  cf_dns --profile DataForge list example.com
  cf_dns list example.com --subdomain www --type A
  cf_dns --json list example.com""",
        formatter_class=HELP_FORMATTER,
    )
    list_parser.add_argument("domain", help="Cloudflare zone, e.g. example.com")
    list_parser.add_argument("--subdomain", help="relative name, @, or fully-qualified name")
    list_parser.add_argument("--type", dest="record_type", type=str.upper, help="record type filter")
    list_parser.set_defaults(handler=cmd_list)

    get_parser = subparsers.add_parser(
        "get",
        help="get one DNS record",
        description="Get one DNS record by domain and subdomain.",
        epilog="""\
Examples:
  cf_dns get example.com www --type A
  cf_dns --json --profile DataForge get example.com @ --type CNAME""",
        formatter_class=HELP_FORMATTER,
    )
    get_parser.add_argument("domain", help="Cloudflare zone, e.g. example.com")
    get_parser.add_argument("subdomain", help="relative name, @, or fully-qualified name")
    get_parser.add_argument("--type", dest="record_type", type=str.upper, help="record type filter")
    get_parser.set_defaults(handler=cmd_get)

    set_parser = subparsers.add_parser(
        "set",
        help="create or update one DNS record",
        description=(
            "Idempotently create or update one unique DNS record. The default type is A "
            "and the default proxy mode is DNS-only."
        ),
        epilog="""\
Examples:
  cf_dns set example.com www 192.0.2.10 --type A --proxied
  cf_dns set example.com app origin.example.net --type CNAME --dns-only
  cf_dns set example.com @ 192.0.2.10 --type A
  cf_dns --dry-run --json set example.com api 192.0.2.20 --type A""",
        formatter_class=HELP_FORMATTER,
    )
    set_parser.add_argument("domain", help="Cloudflare zone, e.g. example.com")
    set_parser.add_argument("subdomain", help="relative name, @, or fully-qualified name")
    set_parser.add_argument("target", help="record content or target")
    set_parser.add_argument(
        "--type", dest="record_type", default="A", type=str.upper, help="record type (default: A)"
    )
    proxy_group = set_parser.add_mutually_exclusive_group()
    proxy_group.add_argument("--proxied", action="store_true", help="enable Cloudflare proxy")
    proxy_group.add_argument(
        "--dns-only", dest="proxied", action="store_false", help="disable Cloudflare proxy"
    )
    set_parser.set_defaults(proxied=False, handler=cmd_set)
    set_parser.add_argument("--ttl", type=int, default=1, help="TTL seconds, or 1 for automatic")

    delete_parser = subparsers.add_parser(
        "delete",
        help="delete one DNS record",
        description="Delete one DNS record. A real deletion requires --yes.",
        epilog="""\
Examples:
  cf_dns --dry-run delete example.com www --type A
  cf_dns delete example.com www --type A --yes""",
        formatter_class=HELP_FORMATTER,
    )
    delete_parser.add_argument("domain", help="Cloudflare zone, e.g. example.com")
    delete_parser.add_argument("subdomain", help="relative name, @, or fully-qualified name")
    delete_parser.add_argument("--type", dest="record_type", type=str.upper, help="record type filter")
    delete_parser.add_argument("--yes", action="store_true", help="confirm deletion")
    delete_parser.set_defaults(handler=cmd_delete)

    profile_parser = subparsers.add_parser(
        "profile",
        help="manage named Cloudflare profiles",
        description="Add, list, select, or remove named Cloudflare API-token profiles.",
        epilog="""\
Examples:
  cf_dns profile add DataForge
  cf_dns profile list
  cf_dns profile default DataForge
  cf_dns profile remove DataForge

Tokens are hidden during interactive entry and never displayed by profile list.""",
        formatter_class=HELP_FORMATTER,
    )
    profile_subparsers = profile_parser.add_subparsers(dest="profile_command", required=True)

    profile_add = profile_subparsers.add_parser(
        "add",
        help="add or replace a profile",
        description="Store an API token under a friendly profile name.",
        epilog="""\
Examples:
  cf_dns profile add DataForge
  cf_dns profile add DataForge --force --default
  CLOUDFLARE_API_TOKEN=... cf_dns profile add DataForge --from-env
  printf '%s\\n' "$TOKEN" | cf_dns profile add DataForge --token-stdin""",
        formatter_class=HELP_FORMATTER,
    )
    profile_add.add_argument("name", help="friendly profile name")
    token_group = profile_add.add_mutually_exclusive_group()
    token_group.add_argument("--token", help="API token (less safe: may remain in shell history)")
    token_group.add_argument(
        "--token-stdin", action="store_true", help="read API token from standard input"
    )
    token_group.add_argument(
        "--from-env", action="store_true", help="read API token from CLOUDFLARE_API_TOKEN"
    )
    profile_add.add_argument("--default", action="store_true", help="make this the default")
    profile_add.add_argument("--force", action="store_true", help="replace an existing profile")
    profile_add.add_argument("--api-base", default=API_BASE, help=argparse.SUPPRESS)
    profile_add.set_defaults(handler=cmd_profile_add, profile_handler=True)

    profile_list = profile_subparsers.add_parser(
        "list",
        help="list profiles without exposing tokens",
        description="List all configured profiles. The default profile is marked with '*'.",
        epilog="""\
Examples:
  cf_dns profile list
  cf_dns --json profile list
  cf_dns profiles""",
        formatter_class=HELP_FORMATTER,
    )
    profile_list.set_defaults(handler=cmd_profile_list, profile_handler=True)

    profile_default = profile_subparsers.add_parser(
        "default",
        help="set the default profile",
        description="Set the profile used when --profile and CF_DNS_PROFILE are absent.",
        formatter_class=HELP_FORMATTER,
    )
    profile_default.add_argument("name", help="configured profile name")
    profile_default.set_defaults(handler=cmd_profile_default, profile_handler=True)

    profile_remove = profile_subparsers.add_parser(
        "remove",
        help="remove a profile",
        description="Remove a stored profile and its token.",
        formatter_class=HELP_FORMATTER,
    )
    profile_remove.add_argument("name", help="configured profile name")
    profile_remove.set_defaults(handler=cmd_profile_remove, profile_handler=True)

    profiles_parser = subparsers.add_parser(
        "profiles",
        help="list named Cloudflare profiles",
        description="List all configured profiles. Alias for 'cf_dns profile list'.",
        formatter_class=HELP_FORMATTER,
    )
    profiles_parser.set_defaults(handler=cmd_profile_list, profile_handler=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if getattr(args, "profile_handler", False):
            args.handler(args)
        else:
            args.handler(args, get_client(args.profile))
        return 0
    except CfDnsError as exc:
        print(f"cf_dns: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("cf_dns: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
