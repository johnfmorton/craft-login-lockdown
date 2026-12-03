<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\services;

use Craft;
use craft\base\Component;
use craft\helpers\Queue;
use craft\helpers\UrlHelper;
use DateTime;
use johnfmorton\loginlockdown\helpers\IpKey;
use johnfmorton\loginlockdown\jobs\SendBlockNotificationJob;
use johnfmorton\loginlockdown\LoginLockdown;
use johnfmorton\loginlockdown\records\BlockedIpRecord;

/**
 * Notification Service
 *
 * Decides whether a block should be reported, and sends email and Pushover
 * notifications from queue jobs.
 *
 * The first block in a throttle window is reported straight away. Later blocks in
 * the window are counted and reported in one digest when it closes. An hourly
 * ceiling caps alerts and digests together, even with the throttle off.
 *
 * @author    John F Morton
 * @package   LoginLockdown
 * @since     1.0.0
 */
class NotificationService extends Component
{
    /**
     * Cache key holding the time the open throttle window started
     */
    private const KEY_WINDOW = 'loginlockdown:notify:window';

    /**
     * Cache key holding the blocks suppressed in the open window
     */
    private const KEY_SUPPRESSED = 'loginlockdown:notify:suppressed';

    /**
     * Cache key prefix for the per-hour notification counter
     */
    private const KEY_HOUR = 'loginlockdown:notify:hour:';

    /**
     * Cache key prefix marking that this hour's ceiling warning was logged
     */
    private const KEY_CEILING_WARNED = 'loginlockdown:notify:ceiling-warned:';

    /**
     * Mutex guarding the window, suppressed list and hourly counter
     */
    private const MUTEX_NAME = 'loginlockdown:notify';

    /**
     * Most IPs listed in a digest (the count covers them all)
     */
    private const DIGEST_IP_LIMIT = 50;

    /**
     * Decide whether a block should be reported, and queue the notification.
     *
     * Nothing is sent from the calling request. If the queue can't take the alert,
     * it is sent synchronously once, so a broken queue doesn't mean silence.
     *
     * @param string $ipAddress The blocked IP address
     * @param int $attemptCount Number of failed attempts
     * @param string|null $username Last attempted username
     */
    public function sendBlockNotification(string $ipAddress, int $attemptCount, ?string $username = null): void
    {
        $settings = LoginLockdown::$plugin->getSettings();

        if (!$settings->getNotifyOnBlockParsed()) {
            return;
        }

        $now = time();
        $blockedUntil = $now + $settings->getLockoutDurationParsed();
        $throttle = $settings->getNotificationThrottleParsed();
        $cache = Craft::$app->getCache();

        $sendAlert = false;
        $openedWindow = false;

        // Decide under a lock so concurrent failed logins can't all open a window or
        // all take the last hourly slot. If the lock isn't free within a few
        // seconds, decide anyway: the counts become approximate, not unbounded.
        $mutex = Craft::$app->getMutex();
        $locked = $mutex->acquire(self::MUTEX_NAME, 5);

        try {
            if ($throttle > 0) {
                // The digest job deletes the window when it runs. The longer TTL
                // only matters if the queue isn't running.
                $openedWindow = $cache->add(self::KEY_WINDOW, $now, $throttle * 2);

                if (!$openedWindow) {
                    $this->addSuppressed($ipAddress, $throttle);
                }
            }

            if ($throttle === 0 || $openedWindow) {
                if ($this->takeHourlySlot()) {
                    $sendAlert = true;
                } else {
                    if ($throttle > 0) {
                        // Report it in this window's digest instead.
                        $this->addSuppressed($ipAddress, $throttle);
                    }
                    $this->warnCeilingReached();
                }
            }
        } finally {
            if ($locked) {
                $mutex->release(self::MUTEX_NAME);
            }
        }

        if ($openedWindow) {
            $this->pushJob(new SendBlockNotificationJob([
                'type' => SendBlockNotificationJob::TYPE_DIGEST,
                'blockedAt' => $now,
            ]), $throttle);
        }

        if ($sendAlert) {
            $pushed = $this->pushJob(new SendBlockNotificationJob([
                'type' => SendBlockNotificationJob::TYPE_ALERT,
                'ipAddress' => $ipAddress,
                'attemptCount' => $attemptCount,
                'username' => $username,
                'blockedAt' => $now,
                'blockedUntil' => $blockedUntil,
            ]));

            if (!$pushed) {
                $this->deliver($ipAddress, $attemptCount, $username, $now, $blockedUntil);
            }
        }
    }

    /**
     * Send one block alert by email and Pushover. Called from the queue job.
     *
     * Delivery errors are logged, not thrown, so a failed Pushover call can't make
     * the job retry and send the email twice.
     */
    public function deliver(
        string $ipAddress,
        int $attemptCount,
        ?string $username,
        int $blockedAt,
        int $blockedUntil,
    ): void {
        $siteName = Craft::$app->getSystemName();
        $activeBlocks = $this->countActiveBlocks();

        $what = IpKey::isKey($ipAddress) ? "the IPv6 network {$ipAddress}" : "IP address {$ipAddress}";
        $message = "Login Lockdown has blocked {$what} on {$siteName}.\n\n";
        $message .= "Details:\n";
        $message .= "- Failed attempts: {$attemptCount}\n";

        if ($username) {
            $message .= "- Last attempted username: {$username}\n";
        }

        $message .= '- Blocked at: ' . date('Y-m-d H:i:s T', $blockedAt) . "\n";
        $message .= '- Block expires: ' . date('Y-m-d H:i:s T', $blockedUntil) . "\n";
        $message .= "- IPs blocked right now: {$activeBlocks}\n\n";
        $message .= 'Manage blocked IPs: ' . $this->blockedIpsUrl() . "\n";

        $this->sendEmail("[{$siteName}] Login Lockdown - IP Blocked", $message);
        $this->sendPushover(
            "Blocked {$ipAddress} after {$attemptCount} failed " . ($attemptCount === 1 ? 'login' : 'logins') . ". {$activeBlocks} " . ($activeBlocks === 1 ? 'IP' : 'IPs') . ' blocked now.',
            "Login Lockdown Alert - {$siteName}",
            0,
        );
    }

    /**
     * Close a throttle window and report the blocks it suppressed. Called from the
     * delayed digest job.
     *
     * @param int $windowOpenedAt Unix time the window opened
     */
    public function sendDigest(int $windowOpenedAt): void
    {
        $cache = Craft::$app->getCache();
        $mutex = Craft::$app->getMutex();
        $locked = $mutex->acquire(self::MUTEX_NAME, 5);

        try {
            $suppressed = $cache->get(self::KEY_SUPPRESSED);
            $cache->delete(self::KEY_SUPPRESSED);

            // Close this window so the next block alerts straight away. A window
            // opened later (after this one expired) belongs to another digest.
            if ($cache->get(self::KEY_WINDOW) === $windowOpenedAt) {
                $cache->delete(self::KEY_WINDOW);
            }

            $count = is_array($suppressed) ? (int)($suppressed['count'] ?? 0) : 0;
            if ($count === 0) {
                return;
            }

            if (!$this->takeHourlySlot()) {
                $this->warnCeilingReached();
                return;
            }
        } finally {
            if ($locked) {
                $mutex->release(self::MUTEX_NAME);
            }
        }

        /** @var string[] $ips */
        $ips = $suppressed['ips'] ?? [];
        $siteName = Craft::$app->getSystemName();
        $minutes = max(1, (int)round((time() - $windowOpenedAt) / 60));
        $activeBlocks = $this->countActiveBlocks();
        $ipWord = $count === 1 ? 'IP' : 'IPs';

        $summary = "Login Lockdown blocked {$count} {$ipWord} on {$siteName} in the last {$minutes} " . ($minutes === 1 ? 'minute' : 'minutes') . " that weren't sent as separate alerts.";

        $message = $summary . "\n\n";
        $message .= "IPs blocked right now: {$activeBlocks}\n\n";
        $message .= count($ips) < $count
            ? 'The first ' . count($ips) . ":\n"
            : "Blocked:\n";
        foreach ($ips as $ip) {
            $message .= "- {$ip}\n";
        }
        $message .= "\nManage blocked IPs: " . $this->blockedIpsUrl() . "\n";

        $this->sendEmail("[{$siteName}] Login Lockdown - {$count} {$ipWord} blocked", $message);
        $this->sendPushover(
            "Blocked {$count} {$ipWord} in the last {$minutes} min without separate alerts. {$activeBlocks} " . ($activeBlocks === 1 ? 'IP' : 'IPs') . ' blocked now.',
            "Login Lockdown Digest - {$siteName}",
            -1,
        );
    }

    /**
     * Push a notification job. Returns false, after logging, if the queue threw.
     *
     * Craft 6's queue returns null instead of a job ID by design, so only an
     * exception counts as failure.
     */
    private function pushJob(SendBlockNotificationJob $job, ?int $delay = null): bool
    {
        try {
            Queue::push($job, null, $delay);
            return true;
        } catch (\Throwable $e) {
            Craft::error(
                "Login Lockdown: Couldn't queue the {$job->type} notification: " . $e->getMessage(),
                __METHOD__
            );
            return false;
        }
    }

    /**
     * Record a block in the open window's suppressed list.
     *
     * Keeps a total count and the first DIGEST_IP_LIMIT addresses. The caller holds
     * the mutex when it can; without it the count may be slightly low.
     */
    private function addSuppressed(string $ipAddress, int $throttle): void
    {
        $cache = Craft::$app->getCache();
        $suppressed = $cache->get(self::KEY_SUPPRESSED);
        if (!is_array($suppressed)) {
            $suppressed = ['count' => 0, 'ips' => []];
        }

        $suppressed['count']++;
        if (count($suppressed['ips']) < self::DIGEST_IP_LIMIT) {
            $suppressed['ips'][] = $ipAddress;
        }

        // Outlives the window (2x throttle) so the digest always finds it.
        $cache->set(self::KEY_SUPPRESSED, $suppressed, $throttle * 3);
    }

    /**
     * Count a notification against this clock hour's ceiling.
     *
     * @return bool Whether there was room under the ceiling
     */
    private function takeHourlySlot(): bool
    {
        $cache = Craft::$app->getCache();
        $key = self::KEY_HOUR . gmdate('YmdH');
        $sent = (int)$cache->get($key);

        if ($sent >= LoginLockdown::$plugin->getSettings()->getMaxNotificationsPerHourParsed()) {
            return false;
        }

        $cache->set($key, $sent + 1, 3600);
        return true;
    }

    /**
     * Log one warning per clock hour when the notification ceiling is reached.
     */
    private function warnCeilingReached(): void
    {
        $hour = gmdate('YmdH');
        if (Craft::$app->getCache()->add(self::KEY_CEILING_WARNED . $hour, true, 3600)) {
            $max = LoginLockdown::$plugin->getSettings()->getMaxNotificationsPerHourParsed();
            Craft::warning(
                "Login Lockdown: Reached the limit of {$max} notifications this hour. IPs are still being blocked; see the Blocked IPs page.",
                __METHOD__
            );
        }
    }

    /**
     * Number of IPs whose block hasn't expired
     */
    private function countActiveBlocks(): int
    {
        return (int)BlockedIpRecord::find()
            ->where(['>', 'blockedUntil', (new DateTime())->format('Y-m-d H:i:s')])
            ->count();
    }

    /**
     * Control panel URL of the Blocked IPs page
     */
    private function blockedIpsUrl(): string
    {
        return UrlHelper::cpUrl('login-lockdown');
    }

    /**
     * Send an email notification, if an address is configured
     */
    private function sendEmail(string $subject, string $body): void
    {
        $email = LoginLockdown::$plugin->getSettings()->getNotifyEmailParsed();
        if (empty($email)) {
            return;
        }

        try {
            Craft::$app->getMailer()
                ->compose()
                ->setTo($email)
                ->setSubject($subject)
                ->setTextBody($body)
                ->send();

            Craft::info("Login Lockdown: Email notification sent to {$email}", __METHOD__);
        } catch (\Throwable $e) {
            Craft::error('Login Lockdown: Failed to send email notification: ' . $e->getMessage(), __METHOD__);
        }
    }

    /**
     * Send a test Pushover notification to verify configuration
     *
     * @return array{success: bool, message: string}
     */
    public function sendTestPushoverNotification(): array
    {
        $settings = LoginLockdown::$plugin->getSettings();

        if (!$settings->getPushoverEnabledParsed()) {
            return [
                'success' => false,
                'message' => Craft::t('login-lockdown', 'Pushover notifications are not enabled.'),
            ];
        }

        $userKey = $settings->getPushoverUserKeyParsed();
        $apiToken = $settings->getPushoverApiTokenParsed();

        if (empty($userKey) || empty($apiToken)) {
            return [
                'success' => false,
                'message' => Craft::t('login-lockdown', 'Pushover User Key and API Token are required.'),
            ];
        }

        $siteName = Craft::$app->getSystemName();
        $message = Craft::t(
            'login-lockdown',
            'This is a test notification from Login Lockdown on {siteName}. Your Pushover configuration is working correctly!',
            ['siteName' => $siteName]
        );

        try {
            $ch = curl_init('https://api.pushover.net/1/messages.json');

            if ($ch === false) {
                return [
                    'success' => false,
                    'message' => Craft::t('login-lockdown', 'Failed to initialize cURL.'),
                ];
            }

            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => [
                    'token' => $apiToken,
                    'user' => $userKey,
                    'message' => $message,
                    'title' => Craft::t('login-lockdown', 'Login Lockdown Test - {siteName}', ['siteName' => $siteName]),
                    'priority' => 0,
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 10,
            ]);

            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($httpCode === 200) {
                Craft::info('Login Lockdown: Test Pushover notification sent successfully', __METHOD__);
                return [
                    'success' => true,
                    'message' => Craft::t('login-lockdown', 'Test notification sent successfully!'),
                ];
            }

            $errorMessage = 'Unknown error';
            if ($response) {
                $responseData = json_decode($response, true);
                if (isset($responseData['errors']) && is_array($responseData['errors'])) {
                    $errorMessage = implode(', ', $responseData['errors']);
                }
            }

            Craft::error("Login Lockdown: Test Pushover notification failed with HTTP {$httpCode}: {$response}", __METHOD__);
            return [
                'success' => false,
                'message' => Craft::t('login-lockdown', 'Pushover API error: {error}', ['error' => $errorMessage]),
            ];
        } catch (\Throwable $e) {
            Craft::error("Login Lockdown: Failed to send test Pushover notification: " . $e->getMessage(), __METHOD__);
            return [
                'success' => false,
                'message' => Craft::t('login-lockdown', 'Error: {error}', ['error' => $e->getMessage()]),
            ];
        }
    }


    /**
     * Send a Pushover notification, if Pushover is enabled and configured
     *
     * @param int $priority Pushover priority: 0 normal, -1 quiet (no sound or vibration)
     */
    private function sendPushover(string $message, string $title, int $priority): void
    {
        $settings = LoginLockdown::$plugin->getSettings();
        $userKey = $settings->getPushoverUserKeyParsed();
        $apiToken = $settings->getPushoverApiTokenParsed();

        if (!$settings->getPushoverEnabledParsed() || empty($userKey) || empty($apiToken)) {
            return;
        }

        try {
            $ch = curl_init('https://api.pushover.net/1/messages.json');

            if ($ch === false) {
                Craft::error('Login Lockdown: Failed to initialize cURL for Pushover', __METHOD__);
                return;
            }

            curl_setopt_array($ch, [
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => [
                    'token' => $apiToken,
                    'user' => $userKey,
                    'message' => $message,
                    'title' => $title,
                    'priority' => $priority,
                    'url' => $this->blockedIpsUrl(),
                    'url_title' => 'Blocked IPs',
                ],
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => 10,
            ]);

            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);

            if ($httpCode === 200) {
                Craft::info('Login Lockdown: Pushover notification sent successfully', __METHOD__);
            } else {
                Craft::error("Login Lockdown: Pushover notification failed with HTTP {$httpCode}: {$response}", __METHOD__);
            }
        } catch (\Throwable $e) {
            Craft::error('Login Lockdown: Failed to send Pushover notification: ' . $e->getMessage(), __METHOD__);
        }
    }
}
