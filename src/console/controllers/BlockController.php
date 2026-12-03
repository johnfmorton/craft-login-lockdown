<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\console\controllers;

use Craft;
use craft\console\Controller;
use craft\helpers\Console;
use johnfmorton\loginlockdown\helpers\IpKey;
use johnfmorton\loginlockdown\LoginLockdown;
use yii\console\ExitCode;

/**
 * Manage blocked IP addresses.
 *
 * @author John F Morton
 * @since 1.1.0
 */
class BlockController extends Controller
{
    /**
     * @var bool Include expired blocks when listing
     */
    public bool $all = false;

    /**
     * @inheritdoc
     */
    public function options($actionID): array
    {
        $options = parent::options($actionID);

        if ($actionID === 'list') {
            $options[] = 'all';
        }

        return $options;
    }

    /**
     * @inheritdoc
     */
    public function optionAliases(): array
    {
        return [
            'a' => 'all',
        ];
    }

    /**
     * List all currently blocked IPs.
     *
     * Example usage:
     * ```
     * # List active blocks only
     * php craft login-lockdown/block/list
     *
     * # Include expired blocks
     * php craft login-lockdown/block/list --all
     * php craft login-lockdown/block/list -a
     * ```
     *
     * @return int
     */
    public function actionList(): int
    {
        $blockedIps = LoginLockdown::$plugin->protectionService->getBlockedIps($this->all);

        if (empty($blockedIps)) {
            $this->stdout("No blocked IPs found.\n");
            return ExitCode::OK;
        }

        $label = $this->all ? "All blocked IPs" : "Currently blocked IPs";
        $this->stdout("{$label}:\n\n");

        $now = new \DateTime();

        foreach ($blockedIps as $record) {
            $blockedUntil = new \DateTime($record->blockedUntil);
            $isExpired = $blockedUntil < $now;
            $status = $isExpired ? '[EXPIRED]' : '[ACTIVE]';

            $this->stdout("  IP: ");
            $this->stdout($record->ipAddress, Console::FG_YELLOW);
            $this->stdout("\n");
            $this->stdout("    Status: {$status}\n");
            $this->stdout("    Reason: {$record->reason}\n");
            $this->stdout("    Attempts: {$record->attemptCount}\n");
            $this->stdout("    Blocked until: {$record->blockedUntil}\n");
            $this->stdout("    Manual block: " . ($record->isManual ? 'Yes' : 'No') . "\n");
            $this->stdout("\n");
        }

        $count = count($blockedIps);
        $this->stdout("Total: {$count} blocked IP(s)\n");

        return ExitCode::OK;
    }

    /**
     * Block an IP address manually.
     *
     * Example usage:
     * ```
     * php craft login-lockdown/block/add 192.168.1.100
     * ```
     *
     * @param string $ipAddress The IP address to block
     * @return int
     */
    public function actionAdd(string $ipAddress): int
    {
        if (!IpKey::isBlockable($ipAddress)) {
            $this->stderr("Invalid IP address or IPv6 network (use /48, /56, /64 or /128): {$ipAddress}\n", Console::FG_RED);
            return ExitCode::USAGE;
        }

        $key = LoginLockdown::$plugin->protectionService->blockIp(
            $ipAddress,
            0,
            'Blocked via CLI',
            true
        );

        $this->stdout("Blocked ");
        $this->stdout($key, Console::FG_YELLOW);
        if (IpKey::isKey($key) && !IpKey::isKey($ipAddress)) {
            $this->stdout(" (the IPv6 network {$ipAddress} belongs to)");
        }
        $this->stdout(".\n");

        return ExitCode::OK;
    }

    /**
     * Unblock an IP address.
     *
     * Example usage:
     * ```
     * php craft login-lockdown/block/remove 192.168.1.100
     * ```
     *
     * @param string $ipAddress The IP address to unblock
     * @return int
     */
    public function actionRemove(string $ipAddress): int
    {
        if (!IpKey::isValid($ipAddress)) {
            $this->stderr("Invalid IP address: {$ipAddress}\n", Console::FG_RED);
            return ExitCode::USAGE;
        }

        $unblocked = LoginLockdown::$plugin->protectionService->unblockIp($ipAddress);

        if ($unblocked) {
            $this->stdout("IP address ");
            $this->stdout($ipAddress, Console::FG_YELLOW);
            $this->stdout(" has been unblocked.\n");
        } else {
            $this->stdout("IP address {$ipAddress} was not found in the block list.\n");
        }

        return ExitCode::OK;
    }

    /**
     * Check if an IP address is currently blocked.
     *
     * Example usage:
     * ```
     * php craft login-lockdown/block/check 192.168.1.100
     * ```
     *
     * @param string $ipAddress The IP address to check
     * @return int
     */
    public function actionCheck(string $ipAddress): int
    {
        if (!IpKey::isValid($ipAddress)) {
            $this->stderr("Invalid IP address: {$ipAddress}\n", Console::FG_RED);
            return ExitCode::USAGE;
        }

        $service = LoginLockdown::$plugin->protectionService;
        $isBlocked = $service->isBlocked($ipAddress);
        $isWhitelisted = $service->isWhitelisted($ipAddress);
        $key = $service->clientKey($ipAddress);

        $this->stdout("IP: ");
        $this->stdout($ipAddress, Console::FG_YELLOW);
        $this->stdout("\n");
        if ($key !== $ipAddress) {
            $this->stdout("Counted as: {$key}\n");
        }

        if ($isWhitelisted) {
            $this->stdout("Status: ", Console::FG_GREEN);
            $this->stdout("WHITELISTED\n", Console::FG_GREEN);
        } elseif ($isBlocked) {
            $block = $service->findActiveBlock($ipAddress);
            $this->stdout("Status: ", Console::FG_RED);
            $this->stdout("BLOCKED", Console::FG_RED);
            $this->stdout($block ? " as {$block->ipAddress} until {$block->blockedUntil}\n" : "\n");
        } else {
            $this->stdout("Status: ", Console::FG_GREEN);
            $this->stdout("NOT BLOCKED\n", Console::FG_GREEN);
        }

        $attempts = $service->getRecentAttempts($ipAddress, 5);
        if ($attempts) {
            $this->stdout("Recent failed logins from {$key}:\n");
            foreach ($attempts as $attempt) {
                $from = $attempt->clientIp ?? $attempt->ipAddress;
                $this->stdout("  {$attempt->dateAttempted}  {$from}  " . ($attempt->username ?? '') . "\n");
            }
        }

        return ExitCode::OK;
    }
}
