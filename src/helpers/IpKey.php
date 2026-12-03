<?php
/**
 * Login Lockdown plugin for Craft CMS 5.x
 *
 * @link      https://supergeekery.com
 * @copyright Copyright (c) 2024 John F Morton
 */

declare(strict_types=1);

namespace johnfmorton\loginlockdown\helpers;

/**
 * Turns client addresses into the keys that attempts and blocks are stored under.
 *
 * An IPv4 address is its own key. An IPv6 address is cut down to its network
 * prefix (default /64), because one customer can use every address in it, so
 * `2001:db8:1:2::5` and `2001:db8:1:2::6` share the key `2001:db8:1:2::/64`.
 * An IPv4 address written in IPv6 form (`::ffff:203.0.113.5`) is treated as the
 * IPv4 address.
 *
 * Pure functions with no Craft dependency, so migrations can use them too.
 *
 * @author    John F Morton
 * @package   LoginLockdown
 * @since     2.3.0
 */
class IpKey
{
    /**
     * IPv6 prefix lengths the setting accepts. Block lookups check an address
     * at every one of them, so a block keeps applying after the setting changes.
     */
    public const IPV6_PREFIX_LENGTHS = [48, 56, 64, 128];

    public const DEFAULT_IPV6_PREFIX_LENGTH = 64;

    /**
     * The key for an address, or the canonical form of a key passed in.
     *
     * A key (`addr/len`) keeps its own length, so applying this twice is safe.
     * Input that isn't an IP address or key is returned unchanged.
     *
     * @param string $input An IP address, or a key such as `2001:db8::/64`
     * @param int $ipv6PrefixLength Prefix length for IPv6 addresses
     */
    public static function forAddress(string $input, int $ipv6PrefixLength = self::DEFAULT_IPV6_PREFIX_LENGTH): string
    {
        $parsed = self::parse($input);
        if ($parsed === null) {
            return $input;
        }

        [$bin, $len, $isKey] = $parsed;

        if (!$isKey) {
            // An address: IPv4 stays whole, IPv6 is cut to the prefix.
            $len = strlen($bin) === 4 ? 32 : $ipv6PrefixLength;
        }

        return self::format($bin, $len);
    }

    /**
     * Every key a block covering this address could be stored under.
     *
     * For an IPv6 address that's its key at each length in IPV6_PREFIX_LENGTHS.
     * For an IPv4 address or a key, it's the one canonical key.
     *
     * @return string[]
     */
    public static function lookupKeys(string $input): array
    {
        $parsed = self::parse($input);
        if ($parsed === null) {
            return [$input];
        }

        [$bin, $len, $isKey] = $parsed;

        if ($isKey || strlen($bin) === 4) {
            return [self::format($bin, $isKey ? $len : 32)];
        }

        $keys = [];
        foreach (self::IPV6_PREFIX_LENGTHS as $length) {
            $keys[] = self::format($bin, $length);
        }

        return array_values(array_unique($keys));
    }

    /**
     * Whether the input is a key (`addr/len`) rather than a single address
     */
    public static function isKey(string $input): bool
    {
        $parsed = self::parse($input);
        return $parsed !== null && $parsed[2] && $parsed[1] < strlen($parsed[0]) * 8;
    }

    /**
     * Whether the input is an IP address or a key with a valid length
     */
    public static function isValid(string $input): bool
    {
        return self::parse($input) !== null;
    }

    /**
     * Whether the input can be blocked: an IP address, or an IPv6 key at one of
     * the lengths block lookups check. Other ranges couldn't be found again.
     */
    public static function isBlockable(string $input): bool
    {
        $parsed = self::parse($input);
        if ($parsed === null) {
            return false;
        }

        [$bin, $len, $isKey] = $parsed;

        if (!$isKey) {
            return true;
        }

        return strlen($bin) === 4
            ? $len === 32
            : in_array($len, self::IPV6_PREFIX_LENGTHS, true);
    }

    /**
     * Whether a range (CIDR, or a single address) contains an address or key.
     *
     * A key is contained only if the whole network it stands for is inside the
     * range.
     */
    public static function rangeContains(string $range, string $input): bool
    {
        $outer = self::parse($range);
        $inner = self::parse($input);

        if ($outer === null || $inner === null || strlen($outer[0]) !== strlen($inner[0])) {
            return false;
        }

        [$outerBin, $outerLen] = $outer;
        [$innerBin, $innerLen] = $inner;

        if ($innerLen < $outerLen) {
            return false;
        }

        return self::mask($outerBin, $outerLen) === self::mask($innerBin, $outerLen);
    }

    /**
     * Parse an address or key.
     *
     * @return array{0: string, 1: int, 2: bool}|null Packed address, prefix
     *     length, and whether the input had a `/len` suffix
     */
    private static function parse(string $input): ?array
    {
        $input = trim($input);
        $len = null;

        if (str_contains($input, '/')) {
            [$input, $lenPart] = explode('/', $input, 2);
            if ($lenPart === '' || !ctype_digit($lenPart)) {
                return null;
            }
            $len = (int)$lenPart;
        }

        // Zone IDs (fe80::1%eth0) aren't meaningful for remote clients.
        if (str_contains($input, '%')) {
            return null;
        }

        $bin = @inet_pton($input);
        if ($bin === false) {
            return null;
        }

        // IPv4-mapped IPv6 (::ffff:0:0/96) is an IPv4 client.
        if (strlen($bin) === 16 && str_starts_with($bin, str_repeat("\0", 10) . "\xff\xff")) {
            $bin = substr($bin, 12);
            if ($len !== null) {
                if ($len < 96) {
                    return null;
                }
                $len -= 96;
            }
        }

        $bits = strlen($bin) * 8;
        if ($len !== null && $len > $bits) {
            return null;
        }

        return [$bin, $len ?? $bits, $len !== null];
    }

    /**
     * Zero every bit past the prefix length
     */
    private static function mask(string $bin, int $len): string
    {
        $bytes = strlen($bin);
        $full = intdiv($len, 8);
        $rest = $len % 8;

        $out = substr($bin, 0, $full);
        if ($full < $bytes) {
            if ($rest > 0) {
                $out .= chr(ord($bin[$full]) & (0xff << (8 - $rest)) & 0xff);
                $full++;
            }
            $out .= str_repeat("\0", $bytes - $full);
        }

        return $out;
    }

    /**
     * Canonical text form: lowercase, zeros compressed, `/len` when it's a network
     */
    private static function format(string $bin, int $len): string
    {
        $bits = strlen($bin) * 8;
        $text = (string)inet_ntop(self::mask($bin, $len));

        return $len < $bits ? "{$text}/{$len}" : $text;
    }
}
