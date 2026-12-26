# Filter
Web filtering for schools made easy

Canopy Filter works with a mix of domain and content filtering, it can be used without a device agent, just a proxy server, which means that deployment is super simple, enforce the proxy server, and trust the mitm cert.

## Trusting the MITM certificate on Linux

Inspected HTTPS traffic is re-signed by `certs/ca.crt`. The client browser must trust this certificate or it will report `tls: unknown certificate authority`.

Generate the CA if needed:

```bash
./utils/generatecerts.sh
```

On Windows, use the batch equivalent (requires OpenSSL on `PATH`, e.g. from Git for Windows):

```bat
utils\generatecerts.bat
```

For Firefox, open **Settings > Privacy & Security > Certificates > View Certificates > Authorities**, import `certs/ca.crt`, and enable trust for websites.

For Chromium-based browsers using the system certificate store:

```bash
sudo cp certs/ca.crt /usr/local/share/ca-certificates/canopy-filter-mitm.crt
sudo update-ca-certificates
```

Restart the browser after installing the certificate. Never install or share `certs/ca.key`; it is the private MITM key.

To test without changing the browser trust store, use `curl` with the CA explicitly:

```bash
curl -v --cacert certs/ca.crt --noproxy "" \
	-x http://127.0.0.1:8080 \
	https://example.org/
```

## Configuration and rule schedules

Low-level settings live in `config.json` (copy `config.example.json`; the real file is gitignored because it holds the database URL). Rules, groups and schedules live in the database.

| Setting | Default | Meaning |
|---|---|---|
| `listen_addr` | `:8080` | Proxy listen address |
| `database.url` | local Postgres | Postgres connection string |
| `timezone` | `Local` | IANA zone (e.g. `Europe/Amsterdam`) that rule schedules are evaluated in |
| `rule_refresh_interval` | `30s` | How often rules are re-read; edits in the database take effect within this time |

### Assigning clients to groups

Each client's group is decided by the IP address it connects to the proxy from, using the `group_networks` table:

```sql
INSERT INTO groups (name) VALUES ('Staff');
INSERT INTO group_networks (network, group_id)
SELECT '10.20.0.0/16', id FROM groups WHERE name = 'Staff';
```

- The most specific matching network wins, so a `10.20.5.0/24` row overrides `10.20.0.0/16`.
- Clients outside every listed network are in group 1 (`Default`), so give group 1 your strictest rules.
- Edits take effect within `rule_refresh_interval`. If a refresh fails, the previous networks stay in force.
- A group can't be deleted while rules or networks still refer to it.
- The proxy must see real client addresses. Behind NAT or a load balancer, all clients look like one address and share a group.
- Request headers such as `X-Group-ID` have no effect on the group.

### Database setup

New databases only need `db/schema.sql`. Older databases need the migrations they are missing, in order, before the filter is upgraded:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/001_groups.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/002_access_log.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/003_sign_in.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/migrations/004_safe_search.sql
```

### Sign-in

The filter can follow people instead of networks. Two optional programs record who is using which address; both only talk to the database, never to the filter:

| Program | Use it when | Config |
|---|---|---|
| `canopy-signin` | People should sign in with Google, Microsoft or any other OpenID Connect provider | `signin.json` (copy `signin.example.json`) |
| `canopy-radius` | The Wi-Fi already has personal logins and can send RADIUS accounting | `radius.json` (copy `radius.example.json`) |

```bash
go build ./cmd/canopy-signin
go build ./cmd/canopy-radius
```

If both report the same address, the most recent report wins.

**Groups.** Someone listed in `users` gets that group wherever they are. Everyone else gets the group of their network, so usually only staff need listing. Usernames are lower case and must match what the source reports: OpenID Connect gives email addresses, while RADIUS may give plain names.

```sql
INSERT INTO users (username, group_id) SELECT 'j.smith@school.example', id FROM groups WHERE name = 'Staff';
```

#### OpenID Connect

1. Register a web application with your provider, with the redirect address `https://signin.school.example/callback`, and fill in `signin.json`. For Microsoft, the issuer is `https://login.microsoftonline.com/<tenant id>/v2.0` and `username_claim` is usually `preferred_username`. For Nextcloud (the "OIDC Identity Provider" app), the issuer is the address of your Nextcloud, and users need a verified email address.
2. Add `accept` rules for the provider's own domains (such as `accounts.google.com`) to every group that requires sign-in, or people can't reach the login page. **Accepted sites work without signing in**, so keep that list short.
3. Turn it on:

```sql
UPDATE sign_in_settings SET login_url = 'https://signin.school.example/login';
UPDATE groups SET require_sign_in = TRUE WHERE name = 'Default';
```

- Don't require sign-in for groups with printers and other devices that have no browser.
- A sign-in belongs to an IP address. It ends after 30 minutes without traffic or after 10 hours (`idle_minutes` and `max_hours` in `sign_in_settings`). If another device gets the same address before then, it is treated as the same person.
- `https://signin.canopy.internal/` shows who is signed in and has a sign-out button. It only exists inside the proxy. Signing out there does not sign out of the Google or Microsoft account.

#### RADIUS

Point your Wi-Fi's RADIUS **accounting** (not authentication) at `canopy-radius`, UDP port 1813, and list each sender with its shared secret in `radius.json`.

- Messages must include the client's address (`Framed-IP-Address`), and interim updates must be on, more often than `session_timeout`.
- Anonymous logins, computer accounts and devices admitted by MAC address are not treated as people.
- Accounting messages are not encrypted. Keep them on a management network.

### SafeSearch and YouTube Restricted Mode

Both are set per group and are off until you turn them on. Changes take effect within seconds, and browsers can't undo them.

```sql
UPDATE groups SET safe_search = TRUE, youtube_mode = 'strict' WHERE name = 'Default'; -- or 'moderate', 'off'
```

- SafeSearch covers Google, Bing and DuckDuckGo, by connecting to the filtered servers they run for this. The filter must be able to reach those directly; it doesn't use an upstream proxy for them.
- Other search engines are not filtered. Block the ones you don't want.
- Neither works on sites with an `accept` rule, since the filter never looks inside those.
- YouTube decides what Restricted Mode hides. Strict also hides many harmless videos, and comments.
- YouTube's phone and tablet apps may ignore the setting.

### Browsing history

The filter writes to the `access_log` table. `kind` is one of:

| Kind | Meaning |
|---|---|
| `visit` | A page opened in a tab. Images, scripts, frames and background calls are not logged. |
| `prefetch` | A page the browser loaded in advance; it may never have been seen. |
| `block` | Any blocked request, with the rule that matched in `reason`. |
| `tunnel` | A connection to an accepted HTTPS site. Only the host is known, and repeats within 10 minutes are logged once. |

- `user_name` is empty if nobody was signed in; `client_ip` is always recorded.
- Logs are kept for 365 days. Change it with `UPDATE log_settings SET retention_days = 90;`. **Lowering it permanently deletes older logs**, within the hour.
- Values of secret-looking URL parameters (tokens, passwords, codes) are replaced by `REDACTED`. Search terms are kept. Secrets in the path of a URL can't be recognised and are stored.
- Sites that load content without opening a new page, such as YouTube, only show the first page.
- Entries are written in the background. If the database is down for long enough to fill the queue (50,000 entries), new ones are dropped and counted in `access_log_gaps`. Queued entries are lost if the filter stops during the outage.

### Schedules

Schedule behavior:

- `start_time` and `end_time` are inclusive and have no timezone of their own; they are read in the configured `timezone`. Set it to the school's zone, since a server (or container) is often on UTC.
- `days_mask` bit 0 is Monday and bit 6 is Sunday (127 = every day).
- Rules switch on and off at their exact start and end time, not on the hour.
- A window whose start is after its end crosses midnight: `22:00`-`06:00` with Monday set runs from Monday 22:00 until Tuesday 06:00. The mask names the day the window starts, so Sunday's overnight window ends on Monday morning.
- A rule with no schedule row is never active.
- If two active rules disagree about the same domain, blocking wins; a more specific domain (`ok.example.com`) still overrides its parent (`example.com`).
- If a refresh fails, the previous rules stay in force and the refresh is retried every few seconds. Only a failed first load leaves a group unfiltered.

## Running the tests

```bash
go test ./...
```

The Postgres tests run the real queries and `db/schema.sql`, and are skipped unless `TEST_DATABASE_URL` is set. Each test works in its own temporary schema, so any database you point it at is left untouched, but use a throwaway one:

```bash
docker run --rm -d --name canopy-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=canopy_test -p 54329:5432 postgres:17
TEST_DATABASE_URL='postgres://postgres:test@localhost:54329/canopy_test?sslmode=disable' go test ./...
docker stop canopy-test-pg
```
