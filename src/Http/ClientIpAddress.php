<?php

declare(strict_types=1);

namespace Impersonate\Http;

/**
 * Resolves the client IP address without trusting client-provided headers.
 *
 * `REMOTE_ADDR` is always the secure default. The `X-Forwarded-For` header is
 * only inspected when the direct peer is listed in the explicitly configured
 * trusted proxy ranges. The whole chain is validated first: if any entry is
 * empty or not an IP address, the header is ignored and the direct peer is
 * used. A valid chain is then walked from right to left, because the right-most
 * value is the one appended by the closest trusted proxy; the first untrusted
 * hop is the client.
 *
 * Trusted proxies support exact IPv4/IPv6 addresses and CIDR ranges with a
 * strict decimal prefix (1-32 for IPv4, 1-128 for IPv6). A `/0` range would
 * trust every peer, so it is rejected. Address families never match across
 * each other: an IPv4-mapped IPv6 peer does not match an IPv4 range.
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
        foreach ($hops as $hop) {
            if (!self::isValidIp($hop)) {
                // A malformed chain cannot be trusted as a whole.
                return $remoteAddress;
            }
        }
        foreach (array_reverse($hops) as $hop) {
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

        [$subnet, $bits] = explode('/', $range, 2);
        // Plain decimal only: no sign, fraction, exponent, whitespace or
        // leading zero, so a typo can never widen the trusted network.
        if (!self::isValidIp($subnet) || preg_match('/^[1-9][0-9]{0,2}\z/', $bits) !== 1) {
            return false;
        }
        return (int) $bits <= strlen((string) inet_pton($subnet)) * 8;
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
