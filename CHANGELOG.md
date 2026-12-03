# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.3.0] - 2026-12-03

> **Upgrading:** back up your database first. This release runs a migration that can't be reverted. If you log in over IPv6 and use the whitelist, add your IPv6 network (for example `2001:db8:1:2::/64`) rather than a single address. See [Whitelisting IPs](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#whitelisting-ips).

### Security

- **IPv6 clients are now counted and blocked by network.** Failed logins and blocks used the exact address. Every IPv6 customer has at least a /64 (2^64 addresses) and can change address freely, so a client rotating addresses was never blocked, and with a low Maximum Failed Attempts got unlimited guesses. A new **IPv6 Prefix Length** setting (default `64`; `48`, `56` and `128` also allowed) groups IPv6 addresses by network. `128` restores exact-address behavior. IPv4 is unchanged. See [How IPv6 clients are counted](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#how-ipv6-clients-are-counted).
- IPv4 addresses written in IPv6 form (`::ffff:203.0.113.5`) are treated as the IPv4 address, for counting, blocking and the whitelist.

### Added

- The whitelist accepts CIDR ranges (`203.0.113.0/24`, `2001:db8:1:2::/64`). A single IPv6 address in the whitelist covers its /64 (or only itself when the prefix length is 128). Entries are validated when settings are saved.
- Manual blocks (Blocked IPs page, `login-lockdown/block/add`, `blockIp()`) accept an IPv6 network ending in `/48`, `/56`, `/64` or `/128`. An IPv6 address is blocked as its network.
- Each failed attempt records the exact address in a new `clientIp` column. `login-lockdown/block/check` shows which network an address counts as, the block covering it, and its recent failed logins.
- `ProtectionService::clientKey()` and `findActiveBlock()`. `blockIp()` now returns the key it stored.

### Changed

- Existing blocks keep covering the address they were created for, and keep applying when the prefix length changes later. Block lookups check an IPv6 address at every supported prefix length.
- The migration adds the `clientIp` column and rewrites stored IPv6 addresses in canonical form (lowercase, zeros compressed). Rows stored as `::ffff:a.b.c.d` are merged into the IPv4 row, keeping the later expiry.
- Notifications name an IPv6 block as a network, and the Blocked IPs page labels it (for example "IPv6 /64").

## [2.2.1] - 2026-12-03

### Fixed

- **Craft CMS 6: failed logins to real accounts are counted again.** On Craft 6 (tested on 6.0.0-beta.1), a wrong password for an existing account returned an HTTP 500 error and wasn't recorded, so those attempts never led to a block. Only unknown usernames were counted. The yii2 adapter turns Craft 6's login-failure event into Yii's `EVENT_LOGIN_FAILURE` for plugins that listen to it, but builds it with a user class the event doesn't accept. On Craft 6 the plugin now listens to Laravel's `Illuminate\Auth\Events\Failed` directly, so the adapter's conversion never runs. Craft 5 is unchanged.

## [2.2.0] - 2026-12-03

### Added

- **Notification throttling.** A new **Notification Throttle** setting (default 900 seconds) sends the first block alert straight away, then collects blocks in the following window into one digest. A visitor rotating through many IP addresses used to trigger one email and one Pushover alert per address. Set it to `0` to get an alert for every block, as before.
- **Max Notifications per Hour** (default 12) caps alerts and digests together, even with the throttle off. Blocking isn't affected; once the cap is reached, the plugin logs one warning per hour.
- Notifications show how many IPs are blocked right now and link to the Blocked IPs page.

### Changed

- **Notifications are sent from the queue**, not during the failed login, so a failed login no longer waits on your mail server or Pushover's API (up to 10 seconds). Alerts arrive as soon as your queue runs them: within seconds with a queue daemon, within a minute with a `queue/run` cron job. With only Craft's `runQueueAutomatically` and no daemon or cron, they wait until someone opens the control panel. See [Notifications are sent from the queue](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#notifications-are-sent-from-the-queue). If the job can't be queued, that alert is sent directly and an error is logged.
- **After updating, restart any long-running queue worker** (`craft queue/listen`, or `php artisan queue:restart` on Craft 6). A worker still running the old code can't run the new notification job.
- A Pushover alert is now one short line; the details are in the email. Digests are sent at Pushover priority -1, so they don't make a sound.
- The "Blocked at" and "Block expires" times in an alert are when the block happened, not when the queue sent the message.

## [2.1.0] - 2026-11-12

### Added

- **Craft CMS 6 support.** Login Lockdown now runs on Craft 6 (beta) as well as Craft 5.9.18+, from the same release, through Craft's Yii2 adapter, which it suggests rather than requires so Craft 5 projects are unaffected.
- On Craft 6, blocked IPs are refused by Laravel middleware on Craft's control panel and site routes. Craft 6 handles logins in Laravel routes, which never fire the Yii `EVENT_BEFORE_ACTION` that enforces blocks on Craft 5, so without this a blocked IP could still log in. It covers the password and passkey login actions and returns the same 403 JSON or HTML response as on Craft 5.
- On Craft 6, the client IP comes from Laravel's request, which honors forwarded headers only from proxies trusted in `bootstrap/app.php`. (The adapter's legacy request would accept a client-supplied `Client-IP`.) The unconfigured-proxy warning from 2.0.1 works on Craft 6 too, and the README's Cloudflare recipe includes Craft 6's `trustProxies` setting.
- README: a comparison of Craft 5 and Craft 6's built-in login protection with what Login Lockdown adds, and a Craft CMS 6 section (requirements, install, `config/craft/` config file, `craft:login-lockdown:*` Artisan commands, trusted proxies).

### Changed

- The rules for refusing a login from a blocked IP now live in one method, `LoginLockdown::refuseBlockedLoginRequest()`, shared by the Craft 5 and Craft 6 paths. Behavior on Craft 5 is unchanged, except that GET requests no longer query the blocks table.
- Added `craftcms/ecs` and `phpstan/phpstan` to the dev dependencies so `composer run check-cs` and `composer run phpstan` work.

## [2.0.1] - 2026-11-12

### Security

- **Client IPs can no longer be spoofed with request headers.** The plugin used Craft's `getUserIP()`, which returns the first valid address from any of `Client-IP`, `X-Forwarded-For`, `X-Forwarded`, `X-Cluster-Client-IP`, `Forwarded-For` or `Forwarded`, taking the left-most (client-controlled) value. Only `X-Forwarded-For` is filtered by `trustedHosts`, and Craft's default `trustedHosts` of `['any']` trusts it anyway. On a site with no proxy in front, an attacker could send a different `Client-IP` with every attempt and never be blocked, or send a victim's IP to lock them out. The plugin now uses the direct connection address unless `trustedHosts` lists specific proxy ranges, and then reads `ipHeaders` (default `X-Forwarded-For`) only from those proxies, right to left.

> **Proxied sites:** if your site is behind Cloudflare, a load balancer, or another reverse proxy and you haven't set `trustedHosts` to its ranges, every visitor will now be seen as the proxy's IP, so failed logins from anyone will block everyone. Before upgrading, configure the real client IP in your web server or Craft; see [Behind Cloudflare or another proxy](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#behind-cloudflare-or-another-proxy) for copy-paste nginx, Apache and Craft settings. The plugin logs a warning when a request carries a Cloudflare (`CF-Connecting-IP`) or Akamai (`True-Client-IP`) header that doesn't match the resolved IP, or a forwarded private address (at most once an hour).

### Fixed

- PHPStan 2.3 findings: dropped an always-true `instanceof Action` check, and documented why the null-safe `$event->user?->username` is needed.

## [2.0.0] - 2026-07-08

> **Breaking (proxied sites only):** client IP detection now respects Craft's trusted-proxy configuration instead of unconditionally trusting forwarding headers. If your site runs behind Cloudflare, a load balancer, or another reverse proxy, configure `trustedHosts`/`ipHeaders` in `config/general.php` (see [proxy configuration guidance](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#how-it-works)) — otherwise all login attempts are attributed to the proxy's IP. Sites with direct connections are unaffected.

### Security

- **Fixed IP spoofing in client IP detection.** `ProtectionService::getClientIp()` previously trusted the `CF-Connecting-IP`, `X-Forwarded-For`, and `X-Real-IP` request headers unconditionally and used the left-most value, which is client-controlled. This let an attacker rotate a header to bypass blocking entirely, bypass the IP whitelist, or spoof a victim's IP to lock a legitimate user out of the Control Panel. IP detection now delegates to Craft's `Request::getUserIP()`, which honors forwarded headers only from proxies you've marked as trusted via `trustedHosts`/`ipHeaders` in `config/general.php`. **Sites behind Cloudflare or a reverse proxy should review the [proxy configuration guidance](https://github.com/johnfmorton/craft-login-lockdown/blob/main/README.md#how-it-works).**
- **Fixed a front-end login block bypass.** Front-end enforcement only recognized a login when the `action` was passed as a POST body param, so a blocked IP could keep attempting logins by targeting the `/actions/users/login` path or query-string form instead. Enforcement now inspects the resolved action, which is invariant across all invocation forms.
- **Bounded database writes from blocked IPs.** A blocked IP that kept hitting the login endpoint previously caused one login-attempt row (plus a re-save of the block row) to be written per request, which an attacker could use to flood the database. Writes for an already-blocked IP are now throttled to at most once per 60 seconds; the 403 block is still returned on every request.

### Changed

- The block response for blocked IPs is now emitted through Craft's response pipeline (via `Craft::$app->end()`) instead of raw `echo`/`exit`, so framework content-type/charset handling, security-header events, and end-of-request cleanup all apply. The response contract (JSON `{success, message, error}` for AJAX, styled HTML otherwise, `X-Login-Lockdown` header, HTTP 403) is unchanged.
- Removed leftover debug logging from the Pushover test action and notification service.

## [1.0.5] - 2026-06-09

### Changed

- Bumped minimum Craft CMS to `^5.9.18` (was `^5.8.0`) so consumers no longer install Craft versions affected by [GHSA-gj2p-p9m4-c8gw](https://github.com/advisories/GHSA-gj2p-p9m4-c8gw), [GHSA-qrgm-p9w5-rrfw](https://github.com/advisories/GHSA-qrgm-p9w5-rrfw), and [GHSA-33m5-hqp9-97pw](https://github.com/advisories/GHSA-33m5-hqp9-97pw), all patched in Craft 5.9.18
- Stopped committing `composer.lock` — distributed plugins shouldn't ship lock files, since consumers resolve dependencies against their own. This also clears noise from Dependabot scans of transitive dependencies that don't actually affect consumers
- Added a `.github/dependabot.yml` restricting Composer scans to direct dependencies and only opening PRs when a new version falls outside the existing constraint, so future Dependabot activity reflects real security updates rather than lockfile churn

## [1.0.4] - 2026-03-24

### Fixed

- Non-admin users with plugin access can now view the blocked IPs page without getting a 403 error
- CP nav item now hidden for users without plugin access permission

## [1.0.3] - 2026-02-04

### Fixed

- Login attempts from already-blocked IPs are now recorded and reset the lockout timer

## [1.0.2] - 2026-02-02

### Fixed

- Corrected GitHub repository URLs in composer.json documentation and support links

## [1.0.1] - 2026-02-02

### Added

- Block expiration time now included in email and Pushover notification messages

## [1.0.0] - 2026-02-02

### Added

- Brute force protection for Craft CMS control panel login
- Brute force protection for front-end login forms
- Configurable failed attempt threshold and time window
- Configurable lockout duration
- IP whitelist to exclude trusted addresses from blocking
- Email notifications when IPs are blocked
- Pushover notifications when IPs are blocked
- Control panel interface for viewing and managing blocked IPs
- CLI commands for managing blocked IPs (`login-lockdown/block/list`, `add`, `remove`, `check`)
- CLI command for cleaning up old records (`login-lockdown/cleanup`)
- Proxy-aware IP detection (Cloudflare, X-Forwarded-For, X-Real-IP)
- Environment variable support for all settings using `$ENV_VAR` syntax

[Unreleased]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.3.0...HEAD
[2.3.0]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/johnfmorton/craft-login-lockdown/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.5...v2.0.0
[1.0.5]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/johnfmorton/craft-login-lockdown/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/johnfmorton/craft-login-lockdown/releases/tag/v1.0.0
