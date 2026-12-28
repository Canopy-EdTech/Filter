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

### Actions

| `action` in `rules` | Meaning |
|---|---|
| `block` | Nobody in the group can open the site |
| `accept` | The site is never inspected over HTTPS, and works without signing in |
| `accept_sign_in` | People must sign in first, even if their group doesn't require it. After that, the same as `accept` |

Only domains, and things on YouTube, can be accepted. With `accept_sign_in`, a connection that is already open keeps working after the person signs out, until the browser closes it. Don't use it for the site people sign in with, or nobody can.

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

The filter and `canopy-radius` create and upgrade their tables when they start, in a Postgres schema called `filter`. Databases set up by hand with older versions are recognised, and their tables are moved there with all their data. Back up before upgrading:

```bash
pg_dump "$DATABASE_URL" -f canopy-backup.sql
```

- The database user must be allowed to create schemas, and must own any older tables.
- Upgrade every filter that shares the database at the same time. Older versions stop working once the tables have moved.
- To run the SQL in this file, start `psql` and enter `SET search_path TO filter;` first. `db/seed.sql` adds example rules.

### Sign-in

The filter can follow people instead of networks. Two optional programs tell it who is using which address; both only talk to the database, never to the filter:

| Program | Use it when |
|---|---|
| `canopy-signin` | People should sign in with Google, Microsoft or any other OpenID Connect provider. It is the login service for all Canopy products, and lives in the Dashboard repository. |
| `canopy-radius` | The Wi-Fi already has personal logins and can send RADIUS accounting. Copy `radius.example.json` to `radius.json`, then `go build ./cmd/canopy-radius`. |

If both report the same address, the most recent report wins.

**Groups.** The first of these that applies decides someone's group:

1. Their own entry in `users`.
2. Their groups at the login provider, such as Nextcloud, if linked in `login_groups`. If several are, the lowest `position` wins. RADIUS doesn't provide these. Changes at the provider apply the next time someone signs in.
3. The network they are on.

Usernames are lower case and must match what the source reports: OpenID Connect gives email addresses, while RADIUS may give plain names.

```sql
INSERT INTO login_groups (name, group_id) SELECT 'teachers', id FROM groups WHERE name = 'Staff'; -- in lower case
INSERT INTO users (username, group_id) SELECT 'j.smith@school.example', id FROM groups WHERE name = 'Staff';
```

#### OpenID Connect

1. Set up `canopy-signin` as described in the Dashboard repository, using the same database. The filter finds it by itself.
2. Add `accept` rules for the provider's own domains (such as `accounts.google.com`) to every group that requires sign-in, or people can't reach the login page. **Accepted sites work without signing in**, so keep that list short, and use `accept_sign_in` for other sites that must not be inspected.
3. Require sign-in:

```sql
UPDATE groups SET require_sign_in = TRUE WHERE name = 'Default';
```

- If you only use RADIUS, turn browser sign-in off: `UPDATE sign_in_settings SET browser_sign_in = FALSE;`.
- Don't require sign-in for groups with printers and other devices that have no browser.
- A sign-in belongs to an IP address. It ends after 30 minutes without traffic or after 10 hours (`idle_minutes` and `max_hours` in `sign_in_settings`). If another device gets the same address before then, it is treated as the same person.
- `https://canopy.internal/` shows who is signed in and has a sign-out button. It only exists inside the proxy. Signing out there does not sign out of the Google or Microsoft account.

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

### YouTube rules

Rules can also be about YouTube channels, categories and videos. The dashboard has a page for them under Filter, YouTube; in SQL:

| Rule type | `pattern` | Applies to |
|---|---|---|
| `youtube_video` | the ID in the video's address | one video |
| `youtube_channel` | the channel's ID, starting with `UC` | all videos of a channel, and its page |
| `youtube_category` | the English name, such as `Gaming` | all videos in it |

`action` is `block` or `accept`, `label` is an optional name for people to read, and groups and schedules work as for other rules. The most specific rule wins: video, then channel, then category. So a blocked category can have allowed channels, and the other way round.

Each group also has these settings, in `groups`:

| Column | Effect |
|---|---|
| `youtube_only_allowed` | Only videos that a rule accepts can be watched. |
| `youtube_shorts` | `hide` removes Shorts from YouTube, and opens links to them as ordinary videos. `block` blocks them, too. Only a rule for the video itself makes an exception. |
| `youtube_hide_comments` | Removes comments and live chat. |

- They work on YouTube's website, on phones as well, and for videos in other sites. For groups with rules about which videos can be watched, YouTube's phone and tablet apps don't play anything, as the filter can't tell what they play.
- Blocked channels also disappear from search results and suggestions. Videos blocked by category may still be listed, but don't play. Advertisements aren't filtered.
- The uploader of a video chooses its category, and many choose badly. Don't rely on categories alone.
- Accepting a video or channel also ignores blocked words on its page. It doesn't bring back what Restricted Mode hides.
- As with SafeSearch, an `accept` rule for `youtube.com` turns all of this off.
- If a page doesn't say what its video is, such as with embedded videos, the filter asks YouTube, without saying who is watching. If that fails and a rule depends on it, the video is blocked.
- All this depends on how YouTube's website works, which changes without notice.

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

### Unblock requests

The block page has a **Request to unblock** button and a request ID, hidden until it is clicked. Staff answer requests, and look up IDs, in the dashboard under Filter, Unblock requests.

- The ID is stored with the block in `access_log.request_id`, and requests in `unblock_requests`. Both are deleted with the rest of the history.
- People can ask within a day of the block. Asking twice for the same site, or the same video on YouTube, counts once, and nobody can have more than 20 requests waiting.
- For blocks on YouTube, `youtube_id` says which video or channel it was, and `youtube_items` what that is called.
- A custom block page needs `{{.RequestID}}` and a form that posts it as `id` to `{{.UnblockURL}}`. For YouTube videos, `{{.Title}}` and `{{.Channel}}` are set. See `blockpage/blockpage.html`. It can use Canopy's design through the templates `canopy-top` and `canopy-bottom`, or be a complete page of its own.

### Schedules

Schedule behavior:

- `start_time` and `end_time` are inclusive and have no timezone of their own; they are read in the configured `timezone`. Set it to the school's zone, since a server (or container) is often on UTC.
- `days_mask` bit 0 is Monday and bit 6 is Sunday (127 = every day).
- Rules switch on and off at their exact start and end time, not on the hour.
- A window whose start is after its end crosses midnight: `22:00`-`06:00` with Monday set runs from Monday 22:00 until Tuesday 06:00. The mask names the day the window starts, so Sunday's overnight window ends on Monday morning.
- A rule with no schedule row is never active.
- If two active rules disagree about the same domain, the stricter one wins (`block`, then `accept_sign_in`, then `accept`); a more specific domain (`ok.example.com`) still overrides its parent (`example.com`).
- If a refresh fails, the previous rules stay in force and the refresh is retried every few seconds. Only a failed first load leaves a group unfiltered.

## Running the tests

```bash
go test ./...
```

The Postgres tests run the real queries and upgrades, and are skipped unless `TEST_DATABASE_URL` is set. Each test creates its own temporary database, so use a throwaway server:

```bash
docker run --rm -d --name canopy-test-pg -e POSTGRES_PASSWORD=test -e POSTGRES_DB=canopy_test -p 54329:5432 postgres:17
TEST_DATABASE_URL='postgres://postgres:test@localhost:54329/canopy_test?sslmode=disable' go test ./...
docker stop canopy-test-pg
```
