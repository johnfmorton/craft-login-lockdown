<?php
/**
 * Login Lockdown plugin for Craft CMS
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\http;

use Illuminate\Auth\Events\Failed;
use Illuminate\Support\Facades\Event;
use johnfmorton\loginlockdown\LoginLockdown;

/**
 * Records failed logins on Craft CMS 6 from Laravel's own `Failed` event.
 *
 * Craft 6's login controller dispatches `Illuminate\Auth\Events\Failed`. The
 * yii2 adapter passes it on as Yii's `UsersController::EVENT_LOGIN_FAILURE`, but
 * only when something listens for that, and in 6.0.0-beta.1 it builds the Yii
 * event with the wrong user class: every wrong password for an existing account
 * then throws a TypeError (HTTP 500) and is never recorded. Listening to the
 * Laravel event directly, and registering no Yii listener on Craft 6, skips the
 * adapter's bridge entirely.
 *
 * Only loaded on Craft 6: it depends on Laravel classes that Craft 5 doesn't
 * have, so it's excluded from PHPStan's Craft 5 analysis (see phpstan.neon).
 */
class FailedLoginListener
{
    public static function register(): void
    {
        Event::listen(Failed::class, [self::class, 'handle']);
    }

    public static function handle(Failed $event): void
    {
        $credentials = is_array($event->credentials) ? $event->credentials : [];
        $loginName = isset($credentials['loginName']) && is_string($credentials['loginName'])
            ? $credentials['loginName']
            : null;

        // `user` is Craft 6's user model when the login name matched an account.
        $username = is_object($event->user) ? ($event->user->username ?? null) : null;

        LoginLockdown::$plugin->handleFailedLogin(
            is_string($username) ? $username : $loginName,
            request()->userAgent(),
        );
    }
}
