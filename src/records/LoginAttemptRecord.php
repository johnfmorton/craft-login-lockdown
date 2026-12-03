<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\records;

use craft\db\ActiveRecord;

/**
 * Login Attempt Record
 *
 * @property int $id
 * @property string $ipAddress The client key: the IPv4 address, or the IPv6 network
 * @property string|null $clientIp The real address (2.3.0+)
 * @property string|null $username
 * @property string|null $userAgent
 * @property string $dateAttempted
 * @property string $dateCreated
 * @property string $dateUpdated
 * @property string $uid
 *
 * @author    John F Morton
 * @package   LoginLockdown
 * @since     1.0.0
 */
class LoginAttemptRecord extends ActiveRecord
{
    /**
     * @inheritdoc
     */
    public static function tableName(): string
    {
        return '{{%loginlockdown_login_attempts}}';
    }
}
