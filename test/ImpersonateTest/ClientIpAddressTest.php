<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Impersonate\Http\ClientIpAddress;
use PHPUnit\Framework\TestCase;

final class ClientIpAddressTest extends TestCase
{
    private function request(array $server)
    {
        return new class ($server) {
            private $server;
            public function __construct($server)
            {
                $this->server = $server;
            }
            public function getServer($key, $default = null)
            {
                return $this->server[$key] ?? $default;
            }
        };
    }

    public function testRemoteAddressIsUsedByDefault(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.1',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]);
        $this->assertSame('192.0.2.1', (new ClientIpAddress())->resolve($request));
    }

    public function testRemoteAddressIsTrimmed(): void
    {
        $request = $this->request(['REMOTE_ADDR' => ' 192.0.2.1 ']);
        $this->assertSame('192.0.2.1', (new ClientIpAddress())->resolve($request));
    }

    public function testForwardedHeaderIsOnlyUsedForATrustedPeer(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.1',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]);
        $this->assertSame(
            '203.0.113.5',
            (new ClientIpAddress(['192.0.2.1']))->resolve($request)
        );
    }

    public function testSpoofedLeftEntryIsIgnored(): void
    {
        // The trusted proxy appended the real client address on the right.
        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.1',
            'HTTP_X_FORWARDED_FOR' => '10.9.9.9, 203.0.113.5',
        ]);
        $this->assertSame(
            '203.0.113.5',
            (new ClientIpAddress(['192.0.2.1']))->resolve($request)
        );
    }

    public function testMultipleProxyHopsAreWalkedFromRightToLeft(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => '10.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '10.9.9.9, 203.0.113.5, 10.0.0.2',
        ]);
        $this->assertSame(
            '203.0.113.5',
            (new ClientIpAddress(['10.0.0.0/8']))->resolve($request)
        );
    }

    public function testAllTrustedHopsFallBackToTheDirectPeer(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => '10.0.0.1',
            'HTTP_X_FORWARDED_FOR' => '10.0.0.2, 10.0.0.3',
        ]);
        $this->assertSame(
            '10.0.0.1',
            (new ClientIpAddress(['10.0.0.0/8']))->resolve($request)
        );
    }

    public function testMalformedForwardedChainFallsBackToTheDirectPeer(): void
    {
        foreach ([
            '203.0.113.5, not-an-ip',
            '203.0.113.5,',
            '>garbage<',
            // Malformed entries beyond the trust boundary also void the chain.
            'not-an-ip, 203.0.113.5',
            ', 203.0.113.5',
            '203.0.113.5,,198.51.100.7',
            '203.0.113.5/32',
        ] as $header) {
            $request = $this->request([
                'REMOTE_ADDR' => '192.0.2.1',
                'HTTP_X_FORWARDED_FOR' => $header,
            ]);
            $this->assertSame(
                '192.0.2.1',
                (new ClientIpAddress(['192.0.2.1']))->resolve($request),
                $header
            );
        }
    }

    public function testInvalidRemoteAddressIsUnknown(): void
    {
        $this->assertSame(
            'unknown',
            (new ClientIpAddress())->resolve($this->request(['REMOTE_ADDR' => 'not-an-ip']))
        );
        $this->assertSame('unknown', (new ClientIpAddress())->resolve($this->request([])));
        $this->assertSame('unknown', (new ClientIpAddress())->resolve(new \stdClass()));
    }

    public function testNonStringServerValuesAreIgnored(): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => ['192.0.2.1'],
            'HTTP_X_FORWARDED_FOR' => null,
        ]);
        $this->assertSame('unknown', (new ClientIpAddress())->resolve($request));
    }

    /** @return array<string, array{string, string, string}> */
    public static function trustedRanges(): array
    {
        return [
            'IPv4 exact' => ['192.0.2.1', '192.0.2.1', '203.0.113.5'],
            'IPv4 /24 inside' => ['192.0.2.1', '192.0.2.0/24', '203.0.113.5'],
            'IPv4 /24 outside' => ['192.0.3.1', '192.0.2.0/24', '192.0.3.1'],
            'IPv4 /25 inside masked bit' => ['192.0.2.1', '192.0.2.0/25', '203.0.113.5'],
            'IPv4 /25 outside masked bit' => ['192.0.2.129', '192.0.2.0/25', '192.0.2.129'],
            'IPv4 /12 inside' => ['172.20.1.1', '172.16.0.0/12', '203.0.113.5'],
            'IPv4 /12 outside' => ['172.32.1.1', '172.16.0.0/12', '172.32.1.1'],
            'IPv4 /1 boundary inside' => ['127.0.0.1', '0.0.0.0/1', '203.0.113.5'],
            'IPv4 /1 boundary outside' => ['128.0.0.1', '0.0.0.0/1', '128.0.0.1'],
            'IPv4 /31 boundary inside' => ['192.0.2.1', '192.0.2.0/31', '203.0.113.5'],
            'IPv4 /31 boundary outside' => ['192.0.2.2', '192.0.2.0/31', '192.0.2.2'],
            'IPv6 /1 boundary inside' => ['2001:db8::1', '::/1', '203.0.113.5'],
            'IPv6 /1 boundary outside' => ['8000::1', '::/1', '8000::1'],
            'IPv6 /127 boundary inside' => ['2001:db8::1', '2001:db8::/127', '203.0.113.5'],
            'IPv6 /127 boundary outside' => ['2001:db8::2', '2001:db8::/127', '2001:db8::2'],
            'IPv6 /128 inside' => ['2001:db8::1', '2001:db8::1/128', '203.0.113.5'],
            'IPv4-mapped IPv6 peer does not match an IPv4 range' =>
                ['::ffff:192.0.2.1', '192.0.2.0/24', '::ffff:192.0.2.1'],
            'IPv4 peer does not match an IPv4-mapped IPv6 range' =>
                ['192.0.2.1', '::ffff:192.0.2.0/120', '192.0.2.1'],
            'IPv4 /32 inside' => ['192.0.2.1', '192.0.2.1/32', '203.0.113.5'],
            'IPv4 /32 mismatched' => ['192.0.2.2', '192.0.2.1/32', '192.0.2.2'],
            'IPv6 exact' => ['2001:db8::1', '2001:db8::1', '203.0.113.5'],
            'IPv6 /32 inside' => ['2001:db8::1', '2001:db8::/32', '203.0.113.5'],
            'IPv6 /32 outside' => ['2001:db9::1', '2001:db8::/32', '2001:db9::1'],
            'IPv6 /33 inside masked bit' => ['2001:db8:7fff::1', '2001:db8::/33', '203.0.113.5'],
            'IPv6 /33 outside masked bit' => ['2001:db8:8000::1', '2001:db8::/33', '2001:db8:8000::1'],
            'IPv4 peer with an IPv6 trusted range' => ['192.0.2.1', '2001:db8::/32', '192.0.2.1'],
        ];
    }

    /** @dataProvider trustedRanges */
    public function testTrustedRanges(string $remote, string $trusted, string $expected): void
    {
        $request = $this->request([
            'REMOTE_ADDR' => $remote,
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]);
        $this->assertSame($expected, (new ClientIpAddress([$trusted]))->resolve($request));
    }

    public function testSettingNormalizationDropsInvalidEntries(): void
    {
        $this->assertSame(
            '192.0.2.1, 10.0.0.0/8, 2001:db8::/32',
            ClientIpAddress::normalizeSetting(' 192.0.2.1 , 10.0.0.0/8, nope, 2001:db8::/32 ')
        );
        $this->assertSame('', ClientIpAddress::normalizeSetting('not-an-ip'));
        $this->assertSame('', ClientIpAddress::normalizeSetting(null));
        $this->assertSame('', ClientIpAddress::normalizeSetting(['192.0.2.1']));
        $this->assertSame('192.0.2.1', ClientIpAddress::normalizeSetting('192.0.2.1,192.0.2.1'));

        $this->assertSame('192.0.2.1/32', ClientIpAddress::normalizeSetting('192.0.2.1/32'));
        $this->assertSame('0.0.0.0/1', ClientIpAddress::normalizeSetting('0.0.0.0/1'));
        $this->assertSame('2001:db8::/128', ClientIpAddress::normalizeSetting('2001:db8::/128'));
        $this->assertSame('::/1', ClientIpAddress::normalizeSetting('::/1'));
    }

    /** @return array<string, array{string}> */
    public static function invalidRanges(): array
    {
        return [
            'IPv4 /0 trusts every peer' => ['0.0.0.0/0'],
            'IPv6 /0 trusts every peer' => ['::/0'],
            'IPv4 prefix too long' => ['192.0.2.0/33'],
            'IPv6 prefix too long' => ['2001:db8::/129'],
            'negative' => ['192.0.2.0/-1'],
            'explicit plus sign' => ['192.0.2.0/+24'],
            'fractional' => ['192.0.2.0/24.5'],
            'fraction that truncates to a broad range' => ['192.0.2.0/0.9'],
            'scientific notation' => ['192.0.2.0/2e1'],
            'hexadecimal' => ['192.0.2.0/0x18'],
            'leading zero' => ['192.0.2.0/024'],
            'inner whitespace' => ['192.0.2.0/ 24'],
            'empty prefix' => ['192.0.2.0/'],
            'letters' => ['192.0.2.0/abc'],
            'extra segment' => ['192.0.2.0/24/extra'],
            'invalid subnet' => ['not-an-ip/24'],
            'missing subnet' => ['/24'],
        ];
    }

    /** @dataProvider invalidRanges */
    public function testMalformedRangesAreDroppedAndNeverTrusted(string $range): void
    {
        $this->assertSame('', ClientIpAddress::normalizeSetting($range));
        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.1',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]);
        $this->assertSame('192.0.2.1', (new ClientIpAddress([$range]))->resolve($request));
    }

    public function testSettingIsUsedByTheResolver(): void
    {

        $resolver = ClientIpAddress::fromSetting('192.0.2.1');
        $request = $this->request([
            'REMOTE_ADDR' => '192.0.2.1',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.5',
        ]);
        $this->assertSame('203.0.113.5', $resolver->resolve($request));
        $this->assertSame(
            '192.0.2.1',
            ClientIpAddress::fromSetting(['192.0.2.1'])->resolve($request)
        );
    }
}
