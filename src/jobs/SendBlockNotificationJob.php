<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\jobs;

use Craft;
use craft\queue\BaseJob;
use johnfmorton\loginlockdown\LoginLockdown;

/**
 * Sends a block alert, or the digest of blocks suppressed during a throttle window.
 *
 * The payload carries only block details. Email addresses and Pushover keys are read
 * from the settings when the job runs, so no secrets are stored in the queue table.
 *
 * @author    John F Morton
 * @package   LoginLockdown
 * @since     2.2.0
 */
class SendBlockNotificationJob extends BaseJob
{
    public const TYPE_ALERT = 'alert';
    public const TYPE_DIGEST = 'digest';

    /**
     * Either TYPE_ALERT or TYPE_DIGEST
     */
    public string $type = self::TYPE_ALERT;

    public string $ipAddress = '';

    public int $attemptCount = 0;

    public ?string $username = null;

    /**
     * Unix time the IP was blocked (alerts), or the window opened (digests)
     */
    public int $blockedAt = 0;

    /**
     * Unix time the block expires (alerts only)
     */
    public int $blockedUntil = 0;

    /**
     * @inheritdoc
     */
    public function execute($queue): void
    {
        $service = LoginLockdown::$plugin->notificationService;

        if ($this->type === self::TYPE_DIGEST) {
            $service->sendDigest($this->blockedAt);
            return;
        }

        $service->deliver(
            $this->ipAddress,
            $this->attemptCount,
            $this->username,
            $this->blockedAt,
            $this->blockedUntil,
        );
    }

    /**
     * @inheritdoc
     */
    protected function defaultDescription(): ?string
    {
        return $this->type === self::TYPE_DIGEST
            ? Craft::t('login-lockdown', 'Sending Login Lockdown block digest')
            : Craft::t('login-lockdown', 'Sending Login Lockdown block alert for {ip}', ['ip' => $this->ipAddress]);
    }
}
