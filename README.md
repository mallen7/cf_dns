# cf_dns

A dependency-free command-line tool for managing Cloudflare DNS records. It is
designed for direct shell use and automation by tools such as Codex.

## Setup

Create a scoped Cloudflare API token with:

- `Zone > Zone > Read`
- `Zone > DNS > Edit`
- Access limited to the zones you want this tool to manage

Add it as a named profile. The secure prompt keeps the token out of shell
history:

```sh
cf_dns profile add personal
```

Profiles are stored in `~/.config/cf_dns/profiles.json`. The directory is
permissioned `700` and the file `600`. The first profile becomes the default.

For non-interactive setup:

```sh
# Read from an existing environment variable
CLOUDFLARE_API_TOKEN='your-token' cf_dns profile add work --from-env

# Read from standard input
printf '%s\n' "$TOKEN" | cf_dns profile add client-a --token-stdin
```

Direct environment-token use remains supported when no default profile exists.
`CF_API_TOKEN` is also accepted.

## Profiles

```sh
cf_dns profile list
cf_dns profiles
cf_dns profile add personal
cf_dns profile add work --default
cf_dns profile default personal
cf_dns profile remove work

# Select a profile for one command
cf_dns --profile work list example.com

# Select a profile for the current shell or automation process
export CF_DNS_PROFILE=work
cf_dns list example.com
```

Profile selection order is `--profile`, `CF_DNS_PROFILE`, the configured
default profile, then `CLOUDFLARE_API_TOKEN`/`CF_API_TOKEN`.

Run `cf_dns --help` for a complete command overview or
`cf_dns COMMAND --help` for command-specific options and examples.

## Usage

```sh
# List all records in a zone
cf_dns list example.com

# Filter records
cf_dns list example.com --subdomain www --type A
cf_dns get example.com www --type A

# Create a DNS-only A record, or update it if it exists
cf_dns set example.com www 192.0.2.10 --type A --dns-only

# Create or update a proxied CNAME
cf_dns set example.com app origin.example.net --type CNAME --proxied

# Use @ for the zone apex
cf_dns set example.com @ 192.0.2.10 --type A --proxied

# Preview a write and emit JSON for automation
cf_dns --json --dry-run set example.com api 192.0.2.20 --type A

# Delete requires an explicit confirmation flag
cf_dns delete example.com www --type A --yes
```

Global flags (`--json`, `--dry-run`, and `--profile`) go before the subcommand.

`set` is idempotent for a unique `(domain, subdomain, record_type)` tuple. It
updates the existing record or creates it when absent. It refuses to choose
when multiple matching records exist.

## Development

```sh
python3 -m unittest discover -s tests -v
```
