# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Login Lockdown is a Craft CMS 5 and 6 plugin that protects login forms from brute force attacks by tracking failed login attempts per IP address and temporarily blocking access after a configurable threshold.

**Stack:** Craft CMS 5.9.18+ / PHP 8.2+, or Craft CMS 6 / PHP 8.5 via the suggested `craftcms/yii2-adapter`. Craft 6 is developed and tested in `~/git/craft6plugindev` (see its `docs/porting-plugins.md`).

## Common Commands

```bash
composer run check-cs           # Check code style (ECS)
composer run fix-cs             # Fix code style issues
composer run phpstan            # Run static analysis (PHPStan level 4)
```

## Architecture

### Plugin Structure

```
src/
├── LoginLockdown.php           # Main plugin class, event registration
├── models/Settings.php         # Plugin settings with env var support
├── services/
│   ├── ProtectionService.php   # Core logic: tracking attempts, blocking IPs
│   └── NotificationService.php # Email and Pushover notifications
├── records/
│   ├── BlockedIpRecord.php     # ActiveRecord for blocked IPs table
│   └── LoginAttemptRecord.php  # ActiveRecord for login attempts table
├── controllers/
│   └── BlockedIpsController.php # CP UI for managing blocked IPs
├── console/controllers/
│   ├── BlockController.php     # CLI: list/add/remove/check blocked IPs
│   └── CleanupController.php   # CLI: cleanup old records
├── migrations/Install.php      # Creates database tables
└── templates/                  # Control panel Twig templates
```

### Event Flow

1. **Failed Login Detection**: `LoginLockdown::handleFailedLogin()`, called from Yii's `UsersController::EVENT_LOGIN_FAILURE` on Craft 5 and from Laravel's `Illuminate\Auth\Events\Failed` (`http/FailedLoginListener`) on Craft 6. Never register the Yii event on Craft 6: the yii2 adapter's bridge for it throws for real accounts (6.0.0-beta.1), turning every wrong password into a 500. Test failed logins on Craft 6 with a real account and a password of 8+ characters (shorter ones fail validation before authentication).
2. **Attempt Recording**: `ProtectionService::recordFailedAttempt()` stores attempt in `loginlockdown_login_attempts`
3. **Threshold Check**: If attempts exceed `maxAttempts` within `attemptWindow`, IP is blocked
4. **Block Enforcement**: `LoginLockdown::refuseBlockedLoginRequest()` decides; it's called from `Application::EVENT_BEFORE_ACTION` on Craft 5 and from `http/BlockedIpMiddleware` (Laravel middleware on the `craft.cp` / `craft.web` route groups) on Craft 6, where logins are Laravel routes that never fire Yii's before-action event. `BlockedIpMiddleware.php` uses Laravel classes, so it's excluded from PHPStan's Craft 5 analysis.
5. **Client IP**: `ProtectionService::getClientIp()`. Craft 5: `REMOTE_ADDR` unless `trustedHosts` lists proxy ranges (never Craft's `getUserIP()`, which trusts client headers). Craft 6: Laravel's `$request->ip()` (trusted proxies in `bootstrap/app.php`). Test spoofing with `Client-IP` / `X-Forwarded-For` headers on any change here.
5a. **Client keys**: `ProtectionService` turns every address into a key with `helpers/IpKey` before storing or comparing it: IPv4 as is, IPv6 cut to `ipv6PrefixLength` (48/56/64/128, default 64, e.g. `2001:db8:1:2::/64`), `::ffff:a.b.c.d` as IPv4. `getClientIp()` still returns the real address (the proxy warning compares it to headers), and `clientIp` on attempts keeps it. Block lookups use `IpKey::lookupKeys()`, which checks an IPv6 address at all four lengths, so blocks survive a change to the setting without re-keying. Only those four lengths are allowed for that reason, and `blockIp()` refuses any other range. A single IPv6 whitelist entry covers its /64 (exact at 128), whatever the prefix setting. Run `IpKey` changes against a test table (IPv4-mapped, partial-byte masks, keys fed back in, invalid input).
6. **Notifications**: `NotificationService::sendBlockNotification()` runs in the login request but only decides: throttle window, digest and hourly ceiling (in Craft's cache, under a mutex). It queues `jobs/SendBlockNotificationJob`, which calls `deliver()` (one alert) or `sendDigest()` (the delayed digest that closes the window). Keep SMTP and Pushover out of the request; if the push throws, it sends synchronously once.

### Settings with Environment Variables

All settings support `$ENV_VAR` syntax. The Settings model has paired properties:
- Raw property (e.g., `$enabled`) - stores the value as entered (may be env var reference)
- Parsed getter (e.g., `getEnabledParsed()`) - resolves env vars and returns typed value

### Database Tables

- `loginlockdown_login_attempts` - Failed login attempts with IP, username, user agent
- `loginlockdown_blocked_ips` - Currently blocked IPs with expiration time

### Proxy-Aware IP Detection

See Event Flow step 5. Since 2.0.1, `ProtectionService::getClientIp()` does **not** use Craft's `getUserIP()`, which trusts client-supplied headers such as `Client-IP`. On Craft 5 it uses `REMOTE_ADDR`, and reads `ipHeaders` right to left only when `trustedHosts` lists specific proxy ranges. On Craft 6 it uses Laravel's `$request->ip()`.

**Do not** reintroduce hand-rolled header trust here (e.g. reading `CF-Connecting-IP`/`X-Forwarded-For` directly and returning the left-most value). That made the block key client-spoofable, which defeated the protection (rotate a header to bypass a block), bypassed the whitelist, and let an attacker spoof a victim's IP to lock a legitimate user out. Sites behind a proxy configure trust in `config/general.php` — the plugin must not trust headers unconditionally.
