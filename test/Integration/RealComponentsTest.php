<?php

declare(strict_types=1);

namespace ImpersonateTest\Integration;

use Impersonate\Log\ImpersonationAuditLogger;
use Impersonate\Service\ActiveImpersonationGrants;
use Impersonate\Service\ImpersonationService;
use Laminas\Authentication\AuthenticationService;
use Laminas\Authentication\Storage\Session as SessionStorage;
use Laminas\ServiceManager\ServiceManager;
use Laminas\Session\Config\SessionConfig;
use Laminas\Session\Container;
use Laminas\Session\SessionManager;
use Omeka\Authentication\Storage\DoctrineWrapper;
use Omeka\Entity\User;
use Omeka\Service\LoggerFactory;
use Omeka\Service\PsrLoggerFactory;
use Omeka\Session\SaveHandler\Db;

/**
 * Exercises the service with Omeka's real session manager configuration and
 * database save handler, Laminas authentication storage and CSRF validator, and
 * Omeka's logger pipeline. Omeka skips session setup on the CLI, so the session
 * is built the way MvcListeners::bootstrapSession() builds it for web requests.
 */
final class RealComponentsTest extends IntegrationTestCase
{
    private SessionManager $manager;
    private string $logFile;

    protected function setUp(): void
    {
        parent::setUp();
        // Booting Omeka on the CLI starts a plain session through the default
        // manager; close it so the manager below registers Omeka's save handler.
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
        $_SESSION = [];
        $config = new SessionConfig();
        $config->setOptions([
            'name' => md5(OMEKA_PATH),
            'use_strict_mode' => true,
            'use_only_cookies' => true,
            'use_cookies' => false,
        ]);
        $this->manager = new SessionManager($config, null, new Db($this->connection()), []);
        Container::setDefaultManager($this->manager);
        $this->manager->start();
        $this->logFile = tempnam(sys_get_temp_dir(), 'impersonate-log');
    }

    protected function tearDown(): void
    {
        // session_destroy() fails through Omeka's handler for a session without
        // a row, so close it and delete its row directly.
        $id = session_id();
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        if ($id !== '') {
            $this->connection()->delete('session', ['id' => $id]);
        }
        Container::setDefaultManager(null);
        @unlink($this->logFile);
        parent::tearDown();
    }

    /** A fresh authentication service reading the session, as on a new request. */
    private function auth(): AuthenticationService
    {
        return new AuthenticationService(new DoctrineWrapper(
            new SessionStorage(null, null, $this->manager),
            $this->entityManager()->getRepository(User::class)
        ));
    }

    private function service(?AuthenticationService $auth = null): ImpersonationService
    {
        return new ImpersonationService(
            $auth ?? $this->auth(),
            $this->entityManager(),
            $this->manager,
            self::services()->get('Omeka\Settings'),
            new ImpersonationAuditLogger($this->omekaLogger()),
            new ActiveImpersonationGrants($this->connection())
        );
    }

    /** Omeka's own logger factories, writing to a temporary file at the default priority. */
    private function omekaLogger()
    {
        $config = self::services()->get('Config');
        $config['logger']['log'] = true;
        $config['logger']['path'] = $this->logFile;
        $services = new ServiceManager(['services' => ['Config' => $config]]);
        $services->setFactory('Omeka\Logger', LoggerFactory::class);
        return (new PsrLoggerFactory())($services, 'Omeka\PsrLogger');
    }

    private function sessionRowExists(string $id): bool
    {
        return (bool) $this->connection()->fetchOne('SELECT COUNT(*) FROM session WHERE id = ?', [$id]);
    }

    /**
     * Persists the session and reopens it under the same identifier, as the
     * next request would. Laminas' writeClose() is not used because it marks
     * the stored session immutable, which only suits the end of a request.
     */
    private function nextRequest(): void
    {
        session_write_close();
        session_start();
    }

    public function testStartAndEndRotateTheSessionAndDestroyThePreviousIdentifiers(): void
    {
        $admin = $this->user('admin@example.com');
        $editor = $this->user('editor@example.com');
        $this->auth()->getStorage()->write($admin);
        $this->nextRequest();
        $adminSessionId = $this->manager->getId();
        $this->assertTrue($this->sessionRowExists($adminSessionId));

        $this->service()->startImpersonation($editor, '127.0.0.1');
        $impersonatedSessionId = $this->manager->getId();
        $this->assertNotSame($adminSessionId, $impersonatedSessionId);
        $this->assertFalse($this->sessionRowExists($adminSessionId), 'the old session is deleted');
        $this->nextRequest();
        $this->assertTrue($this->sessionRowExists($impersonatedSessionId));
        $this->assertSame($editor->getId(), $this->auth()->getIdentity()->getId());
        $this->assertTrue($this->service()->isImpersonating());

        $this->service()->endImpersonation('127.0.0.1');
        $restoredSessionId = $this->manager->getId();
        $this->assertNotSame($impersonatedSessionId, $restoredSessionId);
        $this->assertFalse($this->sessionRowExists($impersonatedSessionId));
        $this->nextRequest();
        $this->assertSame($admin->getId(), $this->auth()->getIdentity()->getId());

        // Presenting a pre-transition identifier gives no identity at all.
        foreach ([$adminSessionId, $impersonatedSessionId] as $oldId) {
            session_write_close();
            session_id($oldId);
            session_start();
            $this->assertNull($this->auth()->getIdentity(), 'an old session ID must not carry any identity');
            $this->assertFalse($this->service()->isImpersonating());
        }
    }

    /**
     * Calls $operation and returns the PHP warnings it raised, so that a real
     * session_regenerate_id() failure is observed rather than converted into a
     * test error.
     *
     * @return string[]
     */
    private function warningsFrom(callable $operation): array
    {
        $warnings = [];
        set_error_handler(function (int $level, string $message) use (&$warnings) {
            $warnings[] = $message;
            return true;
        }, E_WARNING);
        try {
            $operation();
        } finally {
            restore_error_handler();
        }
        return $warnings;
    }

    /**
     * Omeka's database save handler reports a failed destroy for a session that
     * has no row yet, so session_regenerate_id(true) fails and keeps the old ID,
     * while Laminas' regenerateId() reports nothing. Start must fail closed.
     */
    public function testStartFailsClosedWhenOmekasSaveHandlerCannotRotateTheSession(): void
    {
        $admin = $this->user('admin@example.com');
        $this->auth()->getStorage()->write($admin);
        $sessionId = $this->manager->getId();
        $service = $this->service();
        $exception = null;

        $warnings = $this->warningsFrom(function () use ($service, &$exception) {
            try {
                $service->startImpersonation($this->user('editor@example.com'), '127.0.0.1');
            } catch (\RuntimeException $caught) {
                $exception = $caught;
            }
        });

        $this->assertInstanceOf(\RuntimeException::class, $exception);
        $this->assertSame(
            'The session could not be secured, so impersonation was not started.',
            $exception->getMessage()
        );
        $this->assertStringContainsString('session_regenerate_id', implode("\n", $warnings));
        $this->assertSame($sessionId, $this->manager->getId(), 'the ID really did not change');
        $this->assertSame($admin->getId(), $this->auth()->getIdentity()->getId(), 'still the admin');
        $this->assertFalse($this->service()->isImpersonating());
        $this->assertNull((new Container(ImpersonationService::SESSION_NAMESPACE, $this->manager))
            ->offsetGet(ImpersonationService::SESSION_ORIGINAL));
    }

    public function testEndNeverRestoresTheAdminIntoASessionThatCannotRotate(): void
    {
        $admin = $this->user('admin@example.com');
        $editor = $this->user('editor@example.com');
        $this->auth()->getStorage()->write($admin);
        $this->nextRequest();
        $this->service()->startImpersonation($editor, '127.0.0.1');
        // Without persisting, the rotated session has no row and cannot rotate again.
        $exception = null;
        $this->warningsFrom(function () use (&$exception) {
            try {
                $this->service()->endImpersonation('127.0.0.1');
            } catch (\RuntimeException $caught) {
                $exception = $caught;
            }
        });

        $this->assertInstanceOf(\RuntimeException::class, $exception);
        $this->assertNull($this->auth()->getIdentity(), 'signed out, never the admin');
        $this->assertFalse($this->service()->isImpersonating());
    }

    /** The grant's stored form is Omeka's own JSON serialization of user settings. */
    public function testGrantsMatchOmekasUserSettingSerialization(): void
    {
        $adminId = $this->user('admin@example.com')->getId();
        $binding = hash('sha256', 'session');
        $grants = new ActiveImpersonationGrants($this->connection());

        $grants->grant($adminId, $binding);
        $userSettings = self::services()->build('Omeka\Settings\User');
        $this->assertSame($binding, $userSettings->get(ActiveImpersonationGrants::SETTING_ID, null, $adminId));

        $userSettings->set(ActiveImpersonationGrants::SETTING_ID, strtoupper($binding), $adminId);
        $this->assertFalse($grants->isCurrent($adminId, $binding), 'compared exactly, not case-insensitively');
        $userSettings = self::services()->build('Omeka\Settings\User');
        $userSettings->set(ActiveImpersonationGrants::SETTING_ID, $binding, $adminId);
        $this->assertTrue($grants->isCurrent($adminId, $binding));
        $this->assertTrue($grants->consume($adminId, $binding));
        $this->assertFalse($grants->consume($adminId, $binding), 'single use');
        $this->assertFalse($grants->isCurrent($adminId, $binding));
    }

    public function testCsrfTokensUseTheRealValidatorAndExpireOrRotate(): void
    {
        $this->auth()->getStorage()->write($this->user('admin@example.com'));
        $this->nextRequest();
        $service = $this->service();
        $start = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_END, $start));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start . 'x'));

        $this->nextRequest();
        $this->assertTrue($this->service()->isCsrfTokenValid(ImpersonationService::CSRF_START, $start));

        // A request arriving after the 900-second validity window.
        $requestTime = $_SERVER['REQUEST_TIME'];
        $_SERVER['REQUEST_TIME'] = time() + 901;
        try {
            $this->assertFalse(
                $this->service()->isCsrfTokenValid(ImpersonationService::CSRF_START, $start),
                'an expired token is rejected'
            );
        } finally {
            $_SERVER['REQUEST_TIME'] = $requestTime;
        }

        $this->nextRequest();
        $service = $this->service();
        $fresh = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $service->startImpersonation($this->user('editor@example.com'), '127.0.0.1');
        $this->assertFalse(
            $this->service()->isCsrfTokenValid(ImpersonationService::CSRF_START, $fresh),
            'tokens do not survive an identity transition'
        );
    }

    public function testAuditEventsArePersistedAsJsonByOmekasLoggerAtTheDefaultPriority(): void
    {
        $this->assertSame(
            \Laminas\Log\Logger::NOTICE,
            self::services()->get('Config')['logger']['priority'],
            'Omeka keeps its default log priority'
        );
        $this->auth()->getStorage()->write($this->user('admin@example.com'));
        $this->nextRequest();
        $editor = $this->user('editor@example.com');
        $service = $this->service();
        $token = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $service->startImpersonation($editor, '203.0.113.7');
        $this->nextRequest();
        $service->endImpersonation('203.0.113.7');
        $this->service()->recordCsrfFailure('start', '203.0.113.8');

        $events = $this->auditEventsSince($this->logFile, 0);
        $this->assertSame(
            ['impersonation.start', 'impersonation.end', 'impersonation.csrf_rejected'],
            array_column($events, 'event')
        );
        $start = $events[0];
        $this->assertMatchesRegularExpression('/^\S+ NOTICE \(5\): impersonation\.start \{/', $start['line']);
        $this->assertSame('success', $start['payload']['outcome']);
        $this->assertSame($this->user('admin@example.com')->getId(), $start['payload']['original_admin_id']);
        $this->assertSame($editor->getId(), $start['payload']['target_user_id']);
        $this->assertSame('global_admin', $start['payload']['original_role']);
        $this->assertSame('editor', $start['payload']['target_role']);
        $this->assertSame('203.0.113.7', $start['payload']['ip']);
        $this->assertArrayHasKey('timestamp', $start['payload']);
        $this->assertStringContainsString('WARN (4): impersonation.csrf_rejected', $events[2]['line']);
        $this->assertSame('invalid_csrf_token', $events[2]['payload']['reason']);

        $log = file_get_contents($this->logFile);
        foreach ([$this->manager->getId(), $token, 'password', 'cookie'] as $secret) {
            $this->assertStringNotContainsString($secret, $log);
        }
    }
}
