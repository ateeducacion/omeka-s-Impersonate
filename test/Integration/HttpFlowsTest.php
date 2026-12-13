<?php

declare(strict_types=1);

namespace ImpersonateTest\Integration;

/**
 * Drives the real Omeka web server (OMEKA_URL, default http://localhost:8080)
 * with separate cookie jars, as browsers would, and changes accounts and
 * settings in the database as another administrator would mid-session.
 */
final class HttpFlowsTest extends IntegrationTestCase
{
    private const PASSWORDS = [
        'admin@example.com' => 'password',
        'siteadmin@example.com' => '1234',
        'editor@example.com' => '1234',
        'researcher@example.com' => '1234',
    ];

    private int $logOffset;
    /** @var string[] */
    private array $jars = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->assertTrue(
            (bool) (self::services()->get('Config')['logger']['log'] ?? false),
            'Enable Omeka logging (logger.log in config/local.config.php) to check the audit trail.'
        );
        $this->logOffset = self::logSize();
    }

    protected function tearDown(): void
    {
        foreach ($this->jars as $jar) {
            @unlink($jar);
        }
        parent::tearDown();
    }

    private static function baseUrl(): string
    {
        return rtrim(getenv('OMEKA_URL') ?: 'http://localhost:8080', '/');
    }

    private function newJar(): string
    {
        return $this->jars[] = tempnam(sys_get_temp_dir(), 'impersonate-jar');
    }

    /** @return array{status: int, location: string, body: string} */
    private function request(string $jar, string $method, string $path, array $post = []): array
    {
        $handle = curl_init(self::baseUrl() . $path);
        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_COOKIEJAR => $jar,
            CURLOPT_COOKIEFILE => $jar,
            CURLOPT_CUSTOMREQUEST => $method,
        ]);
        if ($method === 'POST') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        $raw = (string) curl_exec($handle);
        $headerSize = curl_getinfo($handle, CURLINFO_HEADER_SIZE);
        $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);
        $headers = substr($raw, 0, $headerSize);
        preg_match('/^Location:\s*(\S+)/mi', $headers, $location);
        return [
            'status' => (int) $status,
            'location' => (string) parse_url($location[1] ?? '', PHP_URL_PATH),
            // Attribute values are HTML-escaped (`/` becomes `&#x2F;`).
            'body' => html_entity_decode(substr($raw, $headerSize), ENT_QUOTES | ENT_HTML5),
        ];
    }

    private function login(string $email): string
    {
        $jar = $this->newJar();
        $page = $this->request($jar, 'GET', '/login');
        $this->assertSame(1, preg_match('/name="loginform_csrf" value="([^"]+)"/', $page['body'], $csrf));
        $result = $this->request($jar, 'POST', '/login', [
            'email' => $email,
            'password' => self::PASSWORDS[$email],
            'loginform_csrf' => $csrf[1],
            'submit' => 'Log in',
        ]);
        $this->assertSame(302, $result['status'], "login as $email");
        return $jar;
    }

    private function sessionCookie(string $jar): string
    {
        foreach (file($jar) as $line) {
            $fields = explode("\t", trim($line));
            if (count($fields) === 7 && $fields[5] === md5('/var/www/html')) {
                return $fields[6];
            }
        }
        return '';
    }

    /** @return array<int, string> Switch controls on Admin > Users, target id => start token. */
    private function switchControls(string $jar): array
    {
        $page = $this->request($jar, 'GET', '/admin/user');
        $this->assertSame(200, $page['status']);
        preg_match_all(
            '#<form method="post" action="/impersonate/start" class="impersonate-switch-form">\s*'
            . '<input type="hidden" name="target_user_id" value="(\d+)">\s*'
            . '<input type="hidden" name="csrf" value="([^"]+)">#',
            $page['body'],
            $matches,
            PREG_SET_ORDER
        );
        $controls = [];
        foreach ($matches as $match) {
            $controls[(int) $match[1]] = $match[2];
        }
        return $controls;
    }

    private function endToken(array $page): ?string
    {
        return preg_match(
            '#action="/impersonate/end" class="impersonate-banner__form">\s*'
            . '<input type="hidden" name="csrf" value="([^"]+)">#',
            $page['body'],
            $match
        ) ? $match[1] : null;
    }

    private function startImpersonating(string $jar, string $email): void
    {
        $targetId = $this->user($email)->getId();
        $controls = $this->switchControls($jar);
        $this->assertArrayHasKey($targetId, $controls, "a switch control for $email");
        $result = $this->request($jar, 'POST', '/impersonate/start', [
            'target_user_id' => $targetId,
            'csrf' => $controls[$targetId],
        ]);
        $this->assertSame(302, $result['status']);
        $this->assertSame('/admin', $result['location']);
    }

    private function assertEvent(string $event, array $expected): array
    {
        foreach ($this->auditEventsSince(self::logPath(), $this->logOffset) as $record) {
            if ($record['event'] === $event && array_intersect_assoc($expected, $record['payload']) == $expected) {
                return $record['payload'];
            }
        }
        $this->fail("No $event audit event with " . json_encode($expected) . ' in ' . self::logPath());
    }

    private function assertSignedOut(string $jar): void
    {
        $admin = $this->request($jar, 'GET', '/admin');
        $this->assertSame(302, $admin['status']);
        $this->assertSame('/login', $admin['location']);
        $login = $this->request($jar, 'GET', '/login');
        $this->assertSame(200, $login['status'], 'the login page renders: no redirect loop');
        $this->assertNull($this->endToken($login));
    }

    public function testSwitchControlsAreRenderedOnlyForUsersTheServerAllows(): void
    {
        $ids = [];
        foreach (['admin', 'siteadmin', 'editor', 'author', 'reviewer', 'researcher'] as $name) {
            $ids[$name] = $this->user("$name@example.com")->getId();
        }

        $admin = $this->login('admin@example.com');
        $this->assertSame(
            [$ids['siteadmin'], $ids['editor'], $ids['author'], $ids['reviewer'], $ids['researcher']],
            $this->sortedKeys($this->switchControls($admin)),
            'every lower role, never the administrator themselves'
        );

        $this->updateUser('researcher@example.com', ['is_active' => 0]);
        $this->assertArrayNotHasKey($ids['researcher'], $this->switchControls($admin), 'inactive users');

        $this->assertSame([], $this->switchControls($this->login('siteadmin@example.com')), 'below the minimum');

        $this->setSetting('impersonate_min_role', 'site_admin');
        $this->assertSame(
            [$ids['editor'], $ids['author'], $ids['reviewer']],
            $this->sortedKeys($this->switchControls($this->login('siteadmin@example.com'))),
            'strictly lower, active roles only'
        );

        $this->startImpersonating($admin, 'siteadmin@example.com');
        $page = $this->request($admin, 'GET', '/admin/user');
        $this->assertNotNull($this->endToken($page), 'the banner is shown');
        $this->assertStringNotContainsString('impersonate-switch-form', $page['body'], 'no nested start controls');
        $this->assertStringNotContainsString('impersonate-post-form', $page['body'], 'no client-side controls');
    }

    private function sortedKeys(array $controls): array
    {
        $keys = array_keys($controls);
        sort($keys);
        return $keys;
    }

    public function testStartAndEndRotateTheSessionCookieAndOldCookiesAreWorthless(): void
    {
        $jar = $this->login('admin@example.com');
        $adminCookie = $this->sessionCookie($jar);
        $this->startImpersonating($jar, 'editor@example.com');
        $impersonatedCookie = $this->sessionCookie($jar);
        $this->assertNotSame($adminCookie, $impersonatedCookie);

        $public = $this->request($jar, 'GET', '/s/demo');
        $this->assertSame(200, $public['status']);
        $endToken = $this->endToken($public);
        $this->assertNotNull($endToken, 'the return control is on public pages too');

        $end = $this->request($jar, 'POST', '/impersonate/end', ['csrf' => $endToken]);
        $this->assertSame(302, $end['status']);
        $this->assertSame('/admin/user', $end['location']);
        $this->assertNotSame($impersonatedCookie, $this->sessionCookie($jar));
        $this->assertNotEmpty($this->switchControls($jar), 'the administrator is back');

        foreach ([$adminCookie, $impersonatedCookie] as $oldCookie) {
            $replay = $this->newJar();
            file_put_contents($replay, sprintf(
                "localhost\tFALSE\t/\tFALSE\t0\t%s\t%s\n",
                md5('/var/www/html'),
                $oldCookie
            ));
            $this->assertSignedOut($replay);
        }

        $admin = $this->user('admin@example.com')->getId();
        $editor = $this->user('editor@example.com')->getId();
        $start = $this->assertEvent(
            'impersonation.start',
            ['original_admin_id' => $admin, 'target_user_id' => $editor]
        );
        $this->assertSame('success', $start['outcome']);
        $this->assertEvent('impersonation.end', ['original_admin_id' => $admin, 'outcome' => 'success']);
    }

    /** @return array<string, array{string, array, string}> */
    public static function midSessionChanges(): array
    {
        return [
            'target promoted to the original role' => [
                'user', ['editor@example.com', ['role' => 'site_admin']], 'insufficient_privilege',
            ],
            'original deactivated' => [
                'user', ['siteadmin@example.com', ['is_active' => 0]], 'original_account_inactive',
            ],
            'original demoted below the minimum role' => [
                'user', ['siteadmin@example.com', ['role' => 'editor']], 'original_below_minimum',
            ],
            'minimum role raised above the original' => [
                'setting', ['impersonate_min_role', 'global_admin'], 'original_below_minimum',
            ],
        ];
    }

    /** @dataProvider midSessionChanges */
    public function testChangesDuringAnImpersonationSignOutWithoutRestoringTheAdmin(
        string $kind,
        array $change,
        string $reason
    ): void {
        $this->setSetting('impersonate_min_role', 'site_admin');
        $jar = $this->login('siteadmin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $this->assertNotNull($this->endToken($this->request($jar, 'GET', '/admin')));

        $kind === 'user' ? $this->updateUser(...$change) : $this->setSetting(...$change);

        $public = $this->request($jar, 'GET', '/s/demo');
        $this->assertSame(200, $public['status'], 'public pages continue as a visitor, no redirect');
        $this->assertNull($this->endToken($public));
        $this->assertSignedOut($jar);
        $terminated = $this->assertEvent('impersonation.terminated', ['reason' => $reason]);
        $this->assertSame('revalidate', $terminated['operation']);
        $this->assertSame($this->user('siteadmin@example.com')->getId(), $terminated['original_admin_id']);
    }

    public function testAdminRequestAfterAnInvariantBreaksRedirectsToLogin(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $this->updateUser('editor@example.com', ['role' => 'global_admin']);

        $admin = $this->request($jar, 'GET', '/admin/user');
        $this->assertSame(302, $admin['status']);
        $this->assertSame('/login', $admin['location']);
        $this->assertSignedOut($jar);
    }

    /**
     * Deactivating the impersonated account drops the session identity; the
     * leftover state is discarded on the next request, so signing in again as
     * that account never revives a way back to the administrator.
     */
    public function testStaleStateCannotBeRevivedByReauthenticatingAsTheTarget(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'researcher@example.com');
        $endToken = $this->endToken($this->request($jar, 'GET', '/s/demo'));
        $this->updateUser('researcher@example.com', ['is_active' => 0]);
        $this->assertSignedOut($jar);
        $this->updateUser('researcher@example.com', ['is_active' => 1]);

        $page = $this->request($jar, 'GET', '/login');
        $this->assertSame(1, preg_match('/name="loginform_csrf" value="([^"]+)"/', $page['body'], $csrf));
        $this->request($jar, 'POST', '/login', [
            'email' => 'researcher@example.com',
            'password' => self::PASSWORDS['researcher@example.com'],
            'loginform_csrf' => $csrf[1],
            'submit' => 'Log in',
        ]);

        $public = $this->request($jar, 'GET', '/s/demo');
        $this->assertNull($this->endToken($public), 'no banner for the independent session');
        $end = $this->request($jar, 'POST', '/impersonate/end', ['csrf' => (string) $endToken]);
        $this->assertContains($end['status'], [400, 403]);
        $this->assertSame([], $this->switchControls($this->login('researcher@example.com')));
        $this->assertSame(
            $this->user('researcher@example.com')->getId(),
            $this->assertEvent('impersonation.terminated', ['reason' => 'identity_mismatch'])['target_user_id']
        );
    }

    public function testSessionAuthenticatedApiRequestsAreRevalidatedToo(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $this->updateUser('admin@example.com', ['is_active' => 0]);

        $api = $this->request($jar, 'GET', '/api-local/items');
        $this->assertSame(200, $api['status'], 'the API answers as a visitor, no redirect');
        $this->assertIsArray(json_decode($api['body'], true));
        $this->assertSignedOut($jar);
        $this->assertEvent('impersonation.terminated', ['reason' => 'original_account_inactive']);
    }

    public function testKeyAuthenticatedApiRequestsLeaveTheImpersonationAlone(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');

        $api = $this->request($jar, 'GET', '/api/items');
        $this->assertSame(200, $api['status']);
        $this->assertIsArray(json_decode($api['body'], true));
        $this->assertNotNull($this->endToken($this->request($jar, 'GET', '/admin')), 'still impersonating');
    }

    public function testRejectedRequestsAreRefusedAndAudited(): void
    {
        $editor = $this->login('editor@example.com');
        $denied = $this->request($editor, 'POST', '/impersonate/start', [
            'target_user_id' => $this->user('researcher@example.com')->getId(),
            'csrf' => 'irrelevant',
        ]);
        // Omeka answers every controller ACL denial with its generic error page
        // and status 500 (an editor gets the same for /admin/module).
        $this->assertSame(500, $denied['status']);
        $this->assertStringContainsString('PermissionDeniedException', $denied['body']);
        $this->assertEvent('impersonation.start_denied', ['reason' => 'acl_denied', 'current_role' => 'editor']);
        $this->assertNull($this->endToken($this->request($editor, 'GET', '/s/demo')), 'nothing started');

        $admin = $this->login('admin@example.com');
        $this->assertSame(405, $this->request($admin, 'GET', '/impersonate/start')['status']);
        $forged = $this->request($admin, 'POST', '/impersonate/start', [
            'target_user_id' => $this->user('editor@example.com')->getId(),
            'csrf' => 'forged',
        ]);
        $this->assertSame(400, $forged['status']);
        $this->assertEvent('impersonation.csrf_rejected', ['reason' => 'invalid_csrf_token']);
        $this->assertNotEmpty($this->switchControls($admin), 'still the administrator');
    }
}
