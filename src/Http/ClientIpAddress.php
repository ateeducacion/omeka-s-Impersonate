<?php

declare(strict_types=1);

namespace Impersonate\Http;

/**
 * Resolves the client IP address without trusting client-provided headers.
 *
 * `REMOTE_ADDR` is always the secure default. The `X-Forwarded-For` header is
 * only inspected when the direct peer is listed in the explicitly configured
 * trusted proxy ranges. Entries are walked from right to left, because the
 * right-most value is the one appended by the closest trusted proxy; malformed
 * chains fall back to the direct peer.
 *
 * Trusted proxies support exact IPv4/IPv6 addresses and CIDR ranges.
 */
final class ClientIpAddress
{
    private const FORWARDED_HEADER = 'HTTP_X_FORWARDED_FOR';
    private const REMOTE_ADDRESS = 'REMOTE_ADDR';
    private const UNKNOWN = 'unknown';

    /** @var string[] */
    private array $trustedProxies;

    /** @param string[] $trustedProxies */
    public function __construct(array $trustedProxies = [])
    {
        $this->trustedProxies = self::normalizeList($trustedProxies);
    }

    /**
     * @param mixed $value
     */
    public static function fromSetting($value): self
    {
        if (!is_string($value)) {
            return new self();
        }
        return new self(explode(',', $value));
    }

    /**
     * @param mixed $value
     */
    public static function normalizeSetting($value): string
    {
        if (!is_string($value)) {
            return '';
        }
        return implode(', ', self::normalizeList(explode(',', $value)));
    }

    /**
     * @param mixed $request A request exposing getServer($key, $default).
     */
    public function resolve($request): string
    {
        $remoteAddress = $this->serverValue($request, self::REMOTE_ADDRESS);
        if (!self::isValidIp($remoteAddress)) {
            return self::UNKNOWN;
        }
        if (!$this->isTrustedProxy($remoteAddress)) {
            return $remoteAddress;
        }

        $forwarded = $this->serverValue($request, self::FORWARDED_HEADER);
        if ($forwarded === '') {
            return $remoteAddress;
        }

        $hops = array_map('trim', explode(',', $forwarded));
        foreach (array_reverse($hops) as $hop) {
            if (!self::isValidIp($hop)) {
                // A malformed chain cannot be trusted: everything left of it
                // may be client-controlled.
                return $remoteAddress;
            }
            if (!$this->isTrustedProxy($hop)) {
                return $hop;
            }
        }

        // Every forwarded hop is a trusted proxy; the direct peer is the only
        // address we can still vouch for.
        return $remoteAddress;
    }

    /**
     * @param mixed $request
     */
    private function serverValue($request, string $key): string
    {
        if (!is_object($request) || !method_exists($request, 'getServer')) {
            return '';
        }
        $value = $request->getServer($key, '');
        return is_string($value) ? trim($value) : '';
    }

    private function isTrustedProxy(string $ip): bool
    {
        foreach ($this->trustedProxies as $range) {
            if (self::ipMatchesRange($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param string[] $entries
     * @return string[]
     */
    private static function normalizeList(array $entries): array
    {
        $valid = [];
        foreach ($entries as $entry) {
            $entry = is_string($entry) ? trim($entry) : '';
            if ($entry !== '' && self::isValidRange($entry)) {
                $valid[$entry] = true;
            }
        }
        return array_keys($valid);
    }

    private static function isValidIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    private static function isValidRange(string $range): bool
    {
        if (strpos($range, '/') === false) {
            return self::isValidIp($range);
        }

        [$subnet, $bits] = array_pad(explode('/', $range, 2), 2, null);
        if (!is_string($subnet) || !self::isValidIp($subnet) || !is_numeric($bits)) {
            return false;
        }
        $binary = inet_pton($subnet);
        if ($binary === false) {
            return false;
        }
        $bits = (int) $bits;
        return $bits >= 0 && $bits <= strlen($binary) * 8;
    }

    private static function ipMatchesRange(string $ip, string $range): bool
    {
        $ipBinary = inet_pton($ip);
        if ($ipBinary === false) {
            return false;
        }

        if (strpos($range, '/') === false) {
            $rangeBinary = inet_pton($range);
            return $rangeBinary !== false && $ipBinary === $rangeBinary;
        }

        [$subnet, $bits] = explode('/', $range, 2);
        $subnetBinary = inet_pton($subnet);
        if ($subnetBinary === false || strlen($ipBinary) !== strlen($subnetBinary)) {
            return false;
        }

        $bits = (int) $bits;
        $wholeBytes = intdiv($bits, 8);
        $remainingBits = $bits % 8;
        if (substr($ipBinary, 0, $wholeBytes) !== substr($subnetBinary, 0, $wholeBytes)) {
            return false;
        }
        if ($remainingBits === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainingBits)) & 0xFF;
        return (ord($ipBinary[$wholeBytes]) & $mask) === (ord($subnetBinary[$wholeBytes]) & $mask);
    }
}
