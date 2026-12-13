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
    /** @var array<string, true> Session IDs the server handed out or the test created. */
    private array $sessionIds = [];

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
        foreach (array_keys($this->sessionIds) as $id) {
            $this->connection()->delete('session', ['id' => $id]);
        }
        parent::tearDown();
    }

    private static function cookieName(): string
    {
        // Omeka names its session cookie after the installation path.
        return md5(OMEKA_PATH);
    }

    private static function baseUrl(): string
    {
        return rtrim(getenv('OMEKA_URL') ?: 'http://localhost:8080', '/');
    }

    private function newJar(): string
    {
        return $this->jars[] = tempnam(sys_get_temp_dir(), 'impersonate-jar');
    }

    /**
     * Sends a request with a cookie jar, as a browser would.
     *
     * @return array{status: int, location: string, body: string}
     */
    private function request(string $jar, string $method, string $path, array $post = []): array
    {
        return $this->send([CURLOPT_COOKIEJAR => $jar, CURLOPT_COOKIEFILE => $jar], $method, $path, $post);
    }

    /**
     * Sends exactly this session cookie in a Cookie header, whatever the host
     * and port, as an attacker replaying a stolen cookie would.
     *
     * @return array{status: int, location: string, body: string}
     */
    private function replay(string $sessionId, string $method, string $path): array
    {
        $this->assertNotSame('', $sessionId);
        return $this->send([CURLOPT_COOKIE => self::cookieName() . '=' . $sessionId], $method, $path);
    }

    /** @return array{status: int, location: string, body: string} */
    private function send(array $options, string $method, string $path, array $post = []): array
    {
        $handle = $this->handle($options, $method, $path, $post);
        return $this->response($handle, (string) curl_exec($handle));
    }

    /** @return \CurlHandle|resource */
    private function handle(array $options, string $method, string $path, array $post = [])
    {
        $handle = curl_init(self::baseUrl() . $path);
        curl_setopt_array($handle, $options + [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CUSTOMREQUEST => $method,
        ]);
        if ($method === 'POST') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($post));
        }
        return $handle;
    }

    /** @return array{status: int, location: string, body: string} */
    private function response($handle, string $raw): array
    {
        $headerSize = curl_getinfo($handle, CURLINFO_HEADER_SIZE);
        $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        curl_close($handle);
        $headers = substr($raw, 0, $headerSize);
        preg_match('/^Location:\s*(\S+)/mi', $headers, $location);
        preg_match_all('/^Set-Cookie:\s*' . self::cookieName() . '=([^;\s]+)/mi', $headers, $issued);
        foreach ($issued[1] as $id) {
            if ($id !== 'deleted') {
                $this->sessionIds[$id] = true;
            }
        }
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
            if (count($fields) === 7 && $fields[5] === self::cookieName()) {
                return $fields[6];
            }
        }
        $this->fail('The cookie jar holds no Omeka session cookie.');
    }

    /** @return array<int, string> Switch controls on Admin > Users, target id => start token. */
    private function switchControls(string $jar): array
    {
        $page = $this->request($jar, 'GET', '/admin/user');
        $this->assertSame(200, $page['status']);
        preg_match_all(
            '#<button type="submit" form="impersonate-switch-form" name="target_user_id" value="(\d+)"#',
            $page['body'],
            $buttons
        );
        $forms = preg_match_all(
            '#<form method="post" action="/impersonate/start" id="impersonate-switch-form">\s*'
            . '<input type="hidden" name="csrf" value="([^"]+)">#',
            $page['body'],
            $form
        );
        $controls = [];
        if (!$buttons[1]) {
            $this->assertSame(0, $forms, 'no start form without a switch control');
            return $controls;
        }
        $this->assertSame(1, $forms, 'one start form for every row');
        // a form nested in the batch form would be dropped by the HTML parser
        $this->assertGreaterThan(
            strpos($page['body'], '</form>', strpos($page['body'], 'id="batch-form"')),
            strpos($page['body'], 'id="impersonate-switch-form"'),
            'the start form follows the batch form'
        );
        foreach ($buttons[1] as $id) {
            $controls[(int) $id] = $form[1][0];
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

    /** A replayed session cookie carries no identity at all. */
    private function assertReplayIsSignedOut(string $sessionId): void
    {
        $admin = $this->replay($sessionId, 'GET', '/admin');
        $this->assertSame(302, $admin['status']);
        $this->assertSame('/login', $admin['location']);
        $this->assertNull($this->endToken($this->replay($sessionId, 'GET', '/s/demo')));
    }

    /**
     * Positive control for the replay helper: the live cookie, sent the same
     * way, is still signed in. Without it, a cookie that never reached the
     * server would make every replay test pass.
     */
    private function assertReplayIsSignedIn(string $sessionId, bool $impersonating): void
    {
        $admin = $this->replay($sessionId, 'GET', '/admin');
        $this->assertSame(200, $admin['status'], 'the replayed cookie reaches the server');
        $this->assertSame($impersonating, $this->endToken($admin) !== null);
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
        $this->assertReplayIsSignedIn($adminCookie, false);
        $this->startImpersonating($jar, 'editor@example.com');
        $impersonatedCookie = $this->sessionCookie($jar);
        $this->assertNotSame($adminCookie, $impersonatedCookie);
        $this->assertReplayIsSignedIn($impersonatedCookie, true);
        $this->assertReplayIsSignedOut($adminCookie);

        $public = $this->request($jar, 'GET', '/s/demo');
        $this->assertSame(200, $public['status']);
        $endToken = $this->endToken($public);
        $this->assertNotNull($endToken, 'the return control is on public pages too');

        $end = $this->request($jar, 'POST', '/impersonate/end', ['csrf' => $endToken]);
        $this->assertSame(302, $end['status']);
        $this->assertSame('/admin/user', $end['location']);
        $restoredCookie = $this->sessionCookie($jar);
        $this->assertNotSame($impersonatedCookie, $restoredCookie);
        $this->assertNotEmpty($this->switchControls($jar), 'the administrator is back');

        $this->assertReplayIsSignedIn($restoredCookie, false);
        foreach ([$adminCookie, $impersonatedCookie] as $oldCookie) {
            $this->assertReplayIsSignedOut($oldCookie);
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

    /** @return array<string, array{bool}> */
    public static function foreignSessions(): array
    {
        return [
            'session ID rotated outside the module' => [true],
            'state copied into another session' => [false],
        ];
    }

    /**
     * The impersonation is bound to the session it was started in: the same
     * stored data under another session ID is terminated, and the
     * administrator is never restored from it.
     *
     * @dataProvider foreignSessions
     */
    public function testImpersonationOnlyWorksInTheSessionThatStartedIt(bool $moved): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $original = $this->sessionCookie($jar);
        $this->assertReplayIsSignedIn($original, true);

        $foreign = bin2hex(random_bytes(16));
        $this->sessionIds[$foreign] = true;
        $data = $this->connection()->fetchOne('SELECT data FROM session WHERE id = ?', [$original]);
        $this->assertNotFalse($data);
        if ($moved) {
            $this->connection()->update('session', ['id' => $foreign], ['id' => $original]);
        } else {
            $this->connection()->insert('session', ['id' => $foreign, 'data' => $data, 'modified' => time()]);
        }

        $admin = $this->replay($foreign, 'GET', '/admin/user');
        $this->assertSame(302, $admin['status']);
        $this->assertSame('/login', $admin['location']);
        $this->assertReplayIsSignedOut($foreign);
        $end = $this->replay($foreign, 'POST', '/impersonate/end');
        $this->assertSame(302, $end['status'], 'no way back to the administrator');
        $this->assertSame('/login', $end['location']);
        $terminated = $this->assertEvent('impersonation.terminated', ['reason' => 'session_mismatch']);
        $this->assertSame($this->user('admin@example.com')->getId(), $terminated['original_admin_id']);
        foreach ($this->auditEventsSince(self::logPath(), $this->logOffset) as $record) {
            $this->assertStringNotContainsString($original, $record['line']);
            $this->assertStringNotContainsString($foreign, $record['line']);
        }

        if (!$moved) {
            $this->assertReplayIsSignedIn($original, true);
        }
    }

    /**
     * Completes a request that read the session before a transition and ends
     * after it. Omeka's Db save handler has no locking and write() is an
     * upsert, so the stale copy recreates the row the transition deleted: this
     * is the call PHP makes at the end of that in-flight request.
     */
    private function finishInFlightRequest(string $sessionId, string $staleCopy): void
    {
        $handler = new \Omeka\Session\SaveHandler\Db($this->connection());
        $handler->open('', self::cookieName());
        $handler->write($sessionId, $staleCopy);
        $this->sessionIds[$sessionId] = true;
    }

    /** @return array<string, array{string}> */
    public static function transitionsRacedByAnInFlightRequest(): array
    {
        return ['return to admin' => ['end'], 'forced termination' => ['terminate']];
    }

    /**
     * Without the module's server-side record, the recreated session showed
     * the banner again and its "Return to admin" restored the administrator
     * a second time from an obsolete session ID.
     *
     * @dataProvider transitionsRacedByAnInFlightRequest
     */
    public function testInFlightRequestCannotReviveAnImpersonationAfterATransition(string $transition): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $obsolete = $this->sessionCookie($jar);
        $endToken = (string) $this->endToken($this->request($jar, 'GET', '/admin'));
        $staleCopy = $this->connection()->fetchOne('SELECT data FROM session WHERE id = ?', [$obsolete]);
        $this->assertIsString($staleCopy);

        if ($transition === 'end') {
            $end = $this->request($jar, 'POST', '/impersonate/end', ['csrf' => $endToken]);
            $this->assertSame('/admin/user', $end['location']);
        } else {
            $this->updateUser('admin@example.com', ['is_active' => 0]);
            $this->assertSignedOut($jar);
            $this->updateUser('admin@example.com', ['is_active' => 1]);
        }
        $this->finishInFlightRequest($obsolete, $staleCopy);
        $this->assertSame(
            $staleCopy,
            $this->connection()->fetchOne('SELECT data FROM session WHERE id = ?', [$obsolete]),
            'precondition: the obsolete session row is back'
        );

        $this->assertReplayIsSignedOut($obsolete);
        $end = $this->send(
            [CURLOPT_COOKIE => self::cookieName() . '=' . $obsolete],
            'POST',
            '/impersonate/end',
            ['csrf' => $endToken]
        );
        $this->assertNotSame('/admin/user', $end['location'], 'no way back to the administrator');
        $this->assertEvent('impersonation.terminated', ['reason' => 'session_revoked']);
        $this->assertNull($this->grant('admin@example.com'), 'no record is left behind');
    }

    /** The administrator's stored grant, read from the table, never from Omeka's settings cache. */
    private function grant(string $email): ?string
    {
        $value = $this->connection()->fetchOne(
            'SELECT value FROM user_setting WHERE id = ? AND user_id = ?',
            ['impersonate_active_session', $this->user($email)->getId()]
        );
        return $value === false ? null : json_decode($value, true);
    }

    /**
     * Controlled concurrency: while this test holds the lock on the
     * administrator's grant row, the requests run concurrently until each of
     * them is blocked on that row in MariaDB; then $whileBlocked runs and the
     * lock is released. Whatever the requests checked before, they all
     * reach their write together.
     *
     * @param array<int, array{array, string, string, array}> $requests send() arguments
     * @return array<int, array{status: int, location: string, body: string}>
     */
    private function raceOnTheGrant(
        string $email,
        string $statement,
        array $requests,
        ?callable $whileBlocked = null
    ): array {
        $connection = $this->connection();
        $connection->beginTransaction();
        $multi = curl_multi_init();
        $handles = [];
        try {
            $connection->fetchOne(
                'SELECT value FROM user_setting WHERE id = ? AND user_id = ? FOR UPDATE',
                ['impersonate_active_session', $this->user($email)->getId()]
            );
            foreach ($requests as $key => $arguments) {
                $handles[$key] = $this->handle(...$arguments);
                curl_multi_add_handle($multi, $handles[$key]);
            }
            $deadline = microtime(true) + 30;
            do {
                curl_multi_exec($multi, $running);
                curl_multi_select($multi, 0.05);
                $blocked = (int) $connection->fetchOne(
                    'SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE INFO LIKE ?',
                    [$statement . '%']
                );
            } while ($blocked < count($requests) && $running && microtime(true) < $deadline);
            $this->assertSame(count($requests), $blocked, 'every request is blocked on the grant row');
            if ($whileBlocked) {
                $whileBlocked();
            }
        } finally {
            $connection->commit();
        }
        do {
            curl_multi_exec($multi, $running);
            curl_multi_select($multi, 0.05);
        } while ($running);
        $responses = [];
        foreach ($handles as $key => $handle) {
            $responses[$key] = $this->response($handle, (string) curl_multi_getcontent($handle));
            curl_multi_remove_handle($multi, $handle);
        }
        curl_multi_close($multi);
        return $responses;
    }

    private function endRequest(string $sessionId, string $endToken): array
    {
        $cookie = [CURLOPT_COOKIE => self::cookieName() . '=' . $sessionId];
        return [$cookie, 'POST', '/impersonate/end', ['csrf' => $endToken]];
    }

    /**
     * Two returns sent at once on the same session: at most one restores the
     * administrator. Omeka's own handler also refuses the second rotation of
     * the same session ID (its destroy() reports the row already deleted), so
     * the losing request may end with an error rather than a redirect.
     */
    public function testConcurrentReturnsNeverBothRestoreTheAdministrator(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $session = $this->sessionCookie($jar);
        $endToken = (string) $this->endToken($this->request($jar, 'GET', '/admin'));

        $responses = $this->raceOnTheGrant('admin@example.com', 'DELETE FROM user_setting', [
            $this->endRequest($session, $endToken),
            $this->endRequest($session, $endToken),
        ]);

        $restored = array_filter($responses, function (array $response): bool {
            return $response['location'] === '/admin/user';
        });
        $this->assertLessThanOrEqual(1, count($restored), 'never two restorations');
        foreach (array_diff_key($responses, $restored) as $response) {
            $this->assertContains($response['status'], [403, 500], 'the other request is refused');
        }
        $ends = array_filter($this->auditEventsSince(self::logPath(), $this->logOffset), function (array $record) {
            return $record['event'] === 'impersonation.end';
        });
        $this->assertCount(count($restored), $ends);
        $this->assertNull($this->grant('admin@example.com'));
    }

    /**
     * The grant is single-use. This return checks it, and while it waits to
     * consume it another request does: as a return that already completed
     * would, its session copy written back by an in-flight request. Without
     * the atomic consumption, this second return restored the administrator
     * again.
     */
    public function testAReturnWhoseGrantWasConsumedMeanwhileNeverRestoresTheAdministrator(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $session = $this->sessionCookie($jar);
        $endToken = (string) $this->endToken($this->request($jar, 'GET', '/admin'));

        $responses = $this->raceOnTheGrant(
            'admin@example.com',
            'DELETE FROM user_setting',
            [$this->endRequest($session, $endToken)],
            function (): void {
                $this->connection()->delete('user_setting', [
                    'id' => 'impersonate_active_session',
                    'user_id' => $this->user('admin@example.com')->getId(),
                ]);
            }
        );

        $this->assertSame(403, $responses[0]['status'], 'refused, not restored');
        $this->assertNotSame('/admin/user', $responses[0]['location']);
        $this->assertEvent('impersonation.terminated', ['reason' => 'session_revoked']);
        $this->assertReplayIsSignedOut($session);
    }

    public function testARevocationRacingANewerImpersonationNeverRemovesItsGrant(): void
    {
        $older = $this->login('admin@example.com');
        $this->startImpersonating($older, 'editor@example.com');
        $olderSession = $this->sessionCookie($older);
        $endToken = (string) $this->endToken($this->request($older, 'GET', '/admin'));
        $newer = $this->login('admin@example.com');
        $this->startImpersonating($newer, 'researcher@example.com');
        $newerSession = $this->sessionCookie($newer);
        $this->assertSame(hash('sha256', $newerSession), $this->grant('admin@example.com'));

        // The older session's return checked its grant just before the newer
        // impersonation replaced it, and reaches its delete just after.
        $this->connection()->update(
            'user_setting',
            ['value' => json_encode(hash('sha256', $olderSession))],
            ['id' => 'impersonate_active_session', 'user_id' => $this->user('admin@example.com')->getId()]
        );
        $responses = $this->raceOnTheGrant(
            'admin@example.com',
            'DELETE FROM user_setting',
            [$this->endRequest($olderSession, $endToken)],
            function () use ($newerSession): void {
                $this->connection()->update(
                    'user_setting',
                    ['value' => json_encode(hash('sha256', $newerSession))],
                    ['id' => 'impersonate_active_session', 'user_id' => $this->user('admin@example.com')->getId()]
                );
            }
        );

        $this->assertSame(403, $responses[0]['status'], 'the superseded session cannot return');
        $this->assertEvent('impersonation.terminated', ['reason' => 'session_revoked']);
        $this->assertSame(hash('sha256', $newerSession), $this->grant('admin@example.com'), 'the newer grant survives');
        $this->assertReplayIsSignedIn($newerSession, true);
    }

    public function testLogoutRevokesTheGrantSoARevivedSessionCannotReturn(): void
    {
        $jar = $this->login('admin@example.com');
        $this->startImpersonating($jar, 'editor@example.com');
        $session = $this->sessionCookie($jar);
        $endToken = (string) $this->endToken($this->request($jar, 'GET', '/admin'));
        $staleCopy = $this->connection()->fetchOne('SELECT data FROM session WHERE id = ?', [$session]);

        $logout = $this->request($jar, 'GET', '/logout');
        $this->assertSame(302, $logout['status']);
        $this->assertSame('/login', $logout['location']);
        $this->assertSignedOut($jar);

        $this->finishInFlightRequest($session, $staleCopy);
        $end = $this->send(
            [CURLOPT_COOKIE => self::cookieName() . '=' . $session],
            'POST',
            '/impersonate/end',
            ['csrf' => $endToken]
        );
        $this->assertNotSame('/admin/user', $end['location'], 'no way back to the administrator');
        $this->assertReplayIsSignedOut($session);
        $this->assertNull($this->grant('admin@example.com'));
        $this->assertEvent('impersonation.terminated', ['operation' => 'logout', 'outcome' => 'terminated']);
        $this->assertEvent('impersonation.terminated', ['reason' => 'session_revoked']);
    }

    public function testOrdinaryLogoutIsUnaffected(): void
    {
        $other = $this->login('admin@example.com');
        $this->startImpersonating($other, 'editor@example.com');
        $grant = $this->grant('admin@example.com');

        $jar = $this->login('admin@example.com');
        $logout = $this->request($jar, 'GET', '/logout');
        $this->assertSame('/login', $logout['location']);
        $this->assertSignedOut($jar);
        $this->assertSame($grant, $this->grant('admin@example.com'), 'another session\'s impersonation is not revoked');
        $this->assertReplayIsSignedIn($this->sessionCookie($other), true);
    }

    /** Posts one of the forms on Admin > Modules for this module. */
    private function changeModuleState(string $jar, string $action): void
    {
        $page = $this->request($jar, 'GET', '/admin/module');
        $this->assertSame(1, preg_match(
            '#<form method="POST" action="(/admin/module/' . $action . '\?id=Impersonate)">'
            . '<input type="hidden" name="csrf" value="([^"]+)">#',
            $page['body'],
            $form
        ), "the $action form");
        $result = $this->request($jar, 'POST', $form[1], ['csrf' => $form[2], 'id' => '']);
        $this->assertSame(302, $result['status']);
        $this->assertSame(
            $action === 'deactivate' ? 0 : 1,
            (int) $this->connection()->fetchOne('SELECT is_active FROM module WHERE id = ?', ['Impersonate'])
        );
    }

    public function testDeactivatingAndReactivatingTheModuleRevokesEveryImpersonation(): void
    {
        $impersonating = $this->login('admin@example.com');
        $this->startImpersonating($impersonating, 'editor@example.com');
        $session = $this->sessionCookie($impersonating);
        $endToken = (string) $this->endToken($this->request($impersonating, 'GET', '/admin'));
        $this->assertNotNull($this->grant('admin@example.com'));
        $unrelated = ['id' => 'locale', 'user_id' => $this->user('admin@example.com')->getId()];
        $this->connection()->insert('user_setting', $unrelated + ['value' => json_encode('es')]);

        try {
            $manager = $this->login('admin@example.com');
            $this->changeModuleState($manager, 'deactivate');
            $this->assertNull($this->grant('admin@example.com'), 'revoked on deactivation');
            $this->assertSame(
                '"es"',
                $this->connection()->fetchOne(
                    'SELECT value FROM user_setting WHERE id = ? AND user_id = ?',
                    array_values($unrelated)
                ),
                'only the module\'s own settings'
            );
            $this->changeModuleState($manager, 'activate');
        } finally {
            $this->connection()->update('module', ['is_active' => 1], ['id' => 'Impersonate']);
            $this->connection()->delete('user_setting', $unrelated);
        }

        $end = $this->send(
            [CURLOPT_COOKIE => self::cookieName() . '=' . $session],
            'POST',
            '/impersonate/end',
            ['csrf' => $endToken]
        );
        $this->assertNotSame('/admin/user', $end['location'], 'the reactivated module does not revive it');
        $this->assertEvent('impersonation.terminated', ['reason' => 'session_revoked']);
    }

    /**
     * Omeka's user form keeps only the settings it defines, and users can
     * edit no other account: nobody can plant or read a grant through them.
     */
    public function testGrantsCannotBeWrittenOrReadThroughUserFormsOrTheApi(): void
    {
        $admin = $this->login('admin@example.com');
        $this->startImpersonating($admin, 'researcher@example.com');
        $grant = $this->grant('admin@example.com');
        $editorId = $this->user('editor@example.com')->getId();
        $adminId = $this->user('admin@example.com')->getId();
        $locale = ['id' => 'locale', 'user_id' => $editorId];
        $previousLocale = $this->connection()->fetchOne(
            'SELECT value FROM user_setting WHERE id = ? AND user_id = ?',
            array_values($locale)
        );

        $editor = $this->login('editor@example.com');
        $form = $this->request($editor, 'GET', "/admin/user/$editorId/edit")['body'];
        $this->assertSame(1, preg_match('/name="csrf" value="([^"]+)"/', $form, $csrf));
        $forged = hash('sha256', 'forged');
        try {
            $saved = $this->request($editor, 'POST', "/admin/user/$editorId/edit", [
                'user-information' => ['o:email' => 'editor@example.com', 'o:name' => 'editor'],
                'user-settings' => ['locale' => 'es', 'impersonate_active_session' => $forged],
                'csrf' => $csrf[1],
            ]);
            $this->assertSame(302, $saved['status'], 'the form was accepted');
            $this->assertSame(
                '"es"',
                $this->connection()->fetchOne(
                    'SELECT value FROM user_setting WHERE id = ? AND user_id = ?',
                    array_values($locale)
                ),
                'positive control: the form\'s own setting is saved'
            );
        } finally {
            $this->connection()->delete('user_setting', $locale);
            if ($previousLocale !== false) {
                $this->connection()->insert('user_setting', $locale + ['value' => $previousLocale]);
            }
        }
        $this->assertNull($this->grant('editor@example.com'), 'the extra field is ignored');
        $this->assertSame(
            403,
            $this->request($editor, 'GET', "/admin/user/$adminId/edit")['status'],
            'another account cannot be edited'
        );
        foreach (["/api-local/users/$adminId", '/api-local/users'] as $path) {
            $api = $this->request($editor, 'GET', $path);
            $this->assertSame(200, $api['status']);
            $this->assertStringNotContainsString('impersonate', $api['body'], $path);
            $this->assertStringNotContainsString($grant, $api['body'], $path);
        }
        $this->assertSame($grant, $this->grant('admin@example.com'));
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
