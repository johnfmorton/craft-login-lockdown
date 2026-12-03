<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\migrations;

use craft\db\Migration;
use craft\db\Query;
use johnfmorton\loginlockdown\helpers\IpKey;
use yii\db\Expression;

/**
 * 2.3.0: keep the real address of each attempt, and store IPv6 values in the
 * canonical form that client keys use.
 *
 * Existing rows keep the exact address they were stored under. Block lookups
 * check an IPv6 address at every supported prefix length, /128 included, so an
 * existing block still refuses its address. New attempts are counted and
 * blocked by network prefix. Only the spelling of stored addresses changes
 * (lowercase, zeros compressed, and `::ffff:a.b.c.d` becomes `a.b.c.d`).
 *
 * Can't be reverted: merged block rows can't be split again.
 */
class m261203_000000_ipv6_prefix_keys extends Migration
{
    private const ATTEMPTS = '{{%loginlockdown_login_attempts}}';
    private const BLOCKS = '{{%loginlockdown_blocked_ips}}';

    /**
     * Add the column before Craft opens the migration's transaction.
     *
     * MySQL commits implicitly on ALTER TABLE. Yii tolerates that, but on Craft 6
     * Laravel's connection then fails the final commit ("There is no active
     * transaction"). Running the DDL first keeps safeUp() to data changes, which
     * stay atomic on both.
     */
    public function up(bool $throwExceptions = false): bool
    {
        if ($this->db->getTableSchema(self::ATTEMPTS, true)?->getColumn('clientIp') === null) {
            $this->addColumn(self::ATTEMPTS, 'clientIp', $this->string(45)->null()->after('ipAddress'));
        }
        $this->db->getSchema()->refreshTableSchema(self::ATTEMPTS);

        return parent::up($throwExceptions);
    }

    public function safeUp(): bool
    {
        // Rows saved before 2.3.0 hold the real address. Rows saved by 2.3.0 code
        // before this migration ran already hold a key (`…/64`), not an address.
        $this->update(self::ATTEMPTS, ['clientIp' => new Expression('[[ipAddress]]')], [
            'and',
            ['clientIp' => null],
            ['not like', 'ipAddress', '/'],
        ], [], false);

        $this->canonicalizeAttempts();
        $this->canonicalizeBlocks();

        return true;
    }

    public function safeDown(): bool
    {
        echo "m261203_000000_ipv6_prefix_keys can't be reverted.\n";
        return false;
    }

    /**
     * One UPDATE per distinct IPv6 spelling that isn't canonical.
     */
    private function canonicalizeAttempts(): void
    {
        foreach ($this->ipv6Values(self::ATTEMPTS) as $value) {
            $canonical = IpKey::forAddress($value, 128);
            if ($canonical !== $value) {
                $this->update(self::ATTEMPTS, ['ipAddress' => $canonical, 'clientIp' => $canonical], ['ipAddress' => $value], [], false);
            }
        }
    }

    /**
     * The blocks table has a unique index on ipAddress, so two spellings of one
     * address (or `::ffff:a.b.c.d` and `a.b.c.d`) are merged into one row.
     */
    private function canonicalizeBlocks(): void
    {
        foreach ($this->ipv6Values(self::BLOCKS) as $value) {
            $canonical = IpKey::forAddress($value, 128);
            if ($canonical === $value) {
                continue;
            }

            $row = (new Query())->from(self::BLOCKS)->where(['ipAddress' => $value])->one($this->db);
            $keeper = (new Query())->from(self::BLOCKS)->where(['ipAddress' => $canonical])->one($this->db);

            if ($row === null) {
                continue;
            }

            // A case-insensitive collation can match the row against itself.
            if ($keeper === null || $keeper['id'] === $row['id']) {
                $this->update(self::BLOCKS, ['ipAddress' => $canonical], ['id' => $row['id']], [], false);
                continue;
            }

            // Merge into the row that already has the canonical form.
            $latest = $row['blockedUntil'] > $keeper['blockedUntil'] ? $row : $keeper;
            $this->delete(self::BLOCKS, ['id' => $row['id']]);
            $this->update(self::BLOCKS, [
                'blockedUntil' => $latest['blockedUntil'],
                'reason' => $latest['reason'],
                'attemptCount' => (int)$row['attemptCount'] + (int)$keeper['attemptCount'],
                'isManual' => $row['isManual'] || $keeper['isManual'],
            ], ['id' => $keeper['id']], [], false);
        }
    }

    /**
     * Distinct stored values that look like IPv6 (they contain a colon)
     *
     * @return string[]
     */
    private function ipv6Values(string $table): array
    {
        return (new Query())
            ->select(['ipAddress'])
            ->distinct()
            ->from($table)
            ->where(['like', 'ipAddress', ':'])
            ->column($this->db);
    }
}
