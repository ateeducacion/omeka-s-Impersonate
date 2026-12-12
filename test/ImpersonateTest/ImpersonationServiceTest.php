<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Log\ImpersonationAuditLogger;
use Impersonate\Module;
use Impersonate\Service\ImpersonationService;
use Laminas\Authentication\AuthenticationService;
use Laminas\Session\Container;
use Laminas\Session\SessionManager;
use Laminas\Validator\Csrf;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;
use Omeka\Permissions\Acl;
use Omeka\Settings\Settings;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ImpersonationServiceTest extends TestCase
{
    private AuthenticationService $authenticationService;
    /** @var EntityManagerInterface&MockObject */
    private $entityManager;
    private Acl $acl;
    private SessionManager $sessionManager;
    private InMemoryStorage $storage;
    private ImpersonationService $service;
    private User $admin;
    private User $target;
    /** @var User[] */
    private array $users = [];

    protected function setUp(): void
    {
        $this->storage = new InMemoryStorage();
        $this->authenticationService = new AuthenticationService(null, $this->storage);

        $this->entityManager = $this->createMock(EntityManagerInterface::class);
        $this->entityManager->method('find')->willReturnCallback(function (string $entity, $id) {
            if ($entity !== User::class) {
                return null;
            }
            foreach ($this->users as $user) {
                if ($user->getId() === (int) $id) {
                    return $user;
                }
            }
            return null;
        });

        $this->acl = new Acl();
        $this->acl->allow('global_admin', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);

        $this->sessionManager = new class extends SessionManager {
            /** @var bool[] */
            public array $regenerated = [];

            public function regenerateId(bool $deleteOldSession = false): void
            {
                $this->regenerated[] = $deleteOldSession;
            }
        };

        $this->admin = new User(1, 'admin@example.com', 'global_admin');
        $this->admin->setName('Admin User');
        $this->target = new User(2, 'editor@example.com', 'editor');
        $this->target->setName('Editor User');
        $this->users = [$this->admin, $this->target];
        $this->storage->write($this->admin);

        $this->service = $this->service();
    }

    private function service(?Settings $settings = null, ?Acl $acl = null): ImpersonationService
    {
        return new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $acl ?? $this->acl,
            $this->sessionManager,
            $settings
        );
    }

    private function session(): Container
    {
        return new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);
    }

    private function serviceWithAudit(RecordingLogger $logger, ?Settings $settings = null): ImpersonationService
    {
        return new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->acl,
            $this->sessionManager,
            $settings,
            new ImpersonationAuditLogger($logger)
        );
    }

    public function testAdminWithPrivilegeCanStartImpersonation(): void
    {
        $this->service->startImpersonation($this->target, '127.0.0.1');

        $this->assertTrue($this->service->isImpersonating());
        $this->assertSame($this->target, $this->service->getImpersonatedUser());
        $this->assertSame($this->target, $this->storage->read());
    }

    public function testEndImpersonationRestoresOriginalUser(): void
    {
        $this->service->startImpersonation($this->target, '127.0.0.1');
        $this->service->endImpersonation('127.0.0.1');

        $this->assertFalse($this->service->isImpersonating());
        $this->assertSame($this->admin, $this->storage->read());
    }

    public function testCannotImpersonateSuperRole(): void
    {
        $super = new User(3, 'super@example.com', 'super');
        $this->expectException(PermissionDeniedException::class);
        $this->service->startImpersonation($super, '127.0.0.1');
    }

    public function testNonPrivilegedUserCannotImpersonate(): void
    {
        $regularUser = new User(4, 'user@example.com', 'editor');
        $this->storage->write($regularUser);

        $this->expectException(PermissionDeniedException::class);
        $this->service->startImpersonation($this->target, '127.0.0.1');
    }

    /**
     * Three distinct users with descending privileges. The second identity is
     * explicitly authorized to impersonate the third, so the only reason the
     * nested attempt can fail is the active-session guard.
     */
    public function testNestedImpersonationIsRejectedWithoutChangingSessionState(): void
    {
        $siteAdmin = new User(5, 'site-admin@example.com', 'site_admin');
        $editor = new User(6, 'editor@example.com', 'editor');
        $this->users = [$this->admin, $siteAdmin, $editor];
        $this->acl->allow('site_admin', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $this->storage->write($this->admin);

        $service = $this->service();
        $service->startImpersonation($siteAdmin, '192.0.2.1');

        $this->assertSame($siteAdmin, $this->storage->read());
        $this->assertSame([true], $this->sessionManager->regenerated);

        $session = $this->session();
        $originalBefore = $session->offsetGet(ImpersonationService::SESSION_ORIGINAL);
        $impersonatedBefore = $session->offsetGet(ImpersonationService::SESSION_IMPERSONATED);

        // The impersonated identity would otherwise be allowed to impersonate the editor.
        $this->assertTrue($service->canImpersonate($editor));

        try {
            $service->startImpersonation($editor, '192.0.2.2');
            $this->fail('Nested impersonation must be rejected.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(\RuntimeException::class, get_class($exception));
            $this->assertSame(
                'An impersonation session is already active. End it before starting a new one.',
                $exception->getMessage()
            );
        }

        $this->assertSame($siteAdmin, $this->storage->read());
        $this->assertSame($originalBefore, $session->offsetGet(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame($impersonatedBefore, $session->offsetGet(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame([true], $this->sessionManager->regenerated);

        $service->endImpersonation('192.0.2.3');
        $this->assertSame($this->admin, $this->storage->read());
    }

    public function testFailedImpersonationDoesNotChangeAuthenticationOrSession(): void
    {
        $equalRole = new User(7, 'other-admin@example.com', 'global_admin');
        $this->users[] = $equalRole;

        try {
            $this->service->startImpersonation($equalRole, '192.0.2.1');
            $this->fail('An equal-role target must be rejected.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame('You do not have permission to impersonate this user.', $exception->getMessage());
        }

        $this->assertSame($this->admin, $this->storage->read());
        $this->assertFalse($this->service->isImpersonating());
        $this->assertSame([], $this->sessionManager->regenerated);
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
    }

    public function testUnauthenticatedAndNonUserIdentitiesCannotManageOrImpersonate(): void
    {
        foreach ([null, new \stdClass(), 'admin'] as $identity) {
            $this->storage->clear();
            if ($identity !== null) {
                $this->storage->write($identity);
            }

            $service = $this->service();
            $this->assertNull($service->currentUser());
            $this->assertFalse($service->currentUserCanManage());
            $this->assertFalse($service->canImpersonate($this->target));

            try {
                $service->startImpersonation($this->target, '192.0.2.1');
                $this->fail('An unauthenticated identity must not start impersonation.');
            } catch (PermissionDeniedException $exception) {
                $this->assertSame(
                    'You must be authenticated to impersonate another user.',
                    $exception->getMessage()
                );
            }

            $this->assertSame($identity, $this->storage->read());
            $this->assertFalse($service->isImpersonating());
            $this->assertSame([], $this->sessionManager->regenerated);
        }
    }

    /** @return array<string, array{string, string}> */
    public static function adjacentRoles(): array
    {
        return [
            'super over global_admin' => ['super', 'global_admin'],
            'global_admin over site_admin' => ['global_admin', 'site_admin'],
            'site_admin over editor' => ['site_admin', 'editor'],
            'editor over reviewer' => ['editor', 'reviewer'],
            'reviewer over author' => ['reviewer', 'author'],
            'author over researcher' => ['author', 'researcher'],
        ];
    }

    /** @dataProvider adjacentRoles */
    public function testHigherRoleCanImpersonateLowerRole(string $higher, string $lower): void
    {
        $this->acl->allow($higher, Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $current = new User(10, 'current@example.com', $higher);
        $target = new User(11, 'target@example.com', $lower);
        $this->users = [$current, $target];
        $this->storage->write($current);

        $service = $this->service();
        $this->assertTrue($service->canImpersonate($target), "$higher must outrank $lower");
        $this->assertFalse($service->canImpersonate($current), 'a user cannot impersonate themselves');
    }

    /** @dataProvider adjacentRoles */
    public function testLowerRoleCannotImpersonateHigherRole(string $higher, string $lower): void
    {
        $this->acl->allow($lower, Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $current = new User(12, 'current@example.com', $lower);
        $target = new User(13, 'target@example.com', $higher);
        $this->users = [$current, $target];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($target));
    }

    public function testEqualRolesCannotImpersonate(): void
    {
        $this->acl->allow('editor', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $current = new User(20, 'one@example.com', 'editor');
        $target = new User(21, 'two@example.com', 'editor');
        $this->users = [$current, $target];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($target));
    }

    /**
     * An unrecognized target role cannot be ranked, so it is never impersonable.
     */
    public function testUnknownTargetRoleCannotBeImpersonated(): void
    {
        $this->acl->allow('researcher', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $current = new User(30, 'researcher@example.com', 'researcher');
        $unknown = new User(31, 'unknown@example.com', 'no_such_role');
        $this->users = [$current, $unknown];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($unknown));
    }

    public function testUnknownCurrentRoleCannotManageEvenWithAnAclGrant(): void
    {
        $this->acl->allow('no_such_role', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $unknown = new User(32, 'unknown@example.com', 'no_such_role');
        $this->users = [$unknown];
        $this->storage->write($unknown);

        $service = $this->service();
        $this->assertFalse($service->currentUserCanManage());
        $this->assertFalse($service->canImpersonate($this->target));
    }

    public function testAclIsNotQueriedForARoleItDoesNotKnow(): void
    {
        $acl = new class extends Acl {
            public function hasRole($role): bool
            {
                return $role !== 'super';
            }
            public function isAllowed($role, ?string $resource = null, ?string $privilege = null): bool
            {
                if ($role === 'super') {
                    throw new \RuntimeException('ACL must not be queried for an unknown role');
                }
                return parent::isAllowed($role, $resource, $privilege);
            }
        };
        $super = new User(33, 'super@example.com', 'super');
        $this->users = [$super];
        $this->storage->write($super);

        $service = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $acl,
            $this->sessionManager
        );
        $this->assertTrue($service->currentUserCanManage(), 'the known hierarchy still applies');
    }

    public function testConfiguredMinimumRoleUsesInclusiveComparison(): void
    {
        $settings = new Settings();
        $settings->set('impersonate_min_role', ' editor ');
        $service = $this->service($settings);

        $editor = new User(40, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertTrue($service->currentUserCanManage(), 'surrounding whitespace is normalized');

        $author = new User(41, 'author@example.com', 'author');
        $this->users = [$author];
        $this->storage->write($author);
        $this->assertFalse($service->currentUserCanManage());

        $settings->set('impersonate_min_role', 'researcher');
        $researcher = new User(42, 'researcher@example.com', 'researcher');
        $this->users = [$researcher];
        $this->storage->write($researcher);
        $this->assertTrue($service->currentUserCanManage());
    }

    public function testAclGrantAndConfiguredMinimumRoleAreIndependent(): void
    {
        $settings = new Settings();
        $settings->set('impersonate_min_role', 'global_admin');

        $researcher = new User(50, 'researcher@example.com', 'researcher');
        $this->users = [$researcher];
        $this->storage->write($researcher);
        $acl = new Acl();
        $acl->allow('researcher', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $this->assertTrue(
            $this->service($settings, $acl)->currentUserCanManage(),
            'an ACL grant is enough even below the configured minimum role'
        );

        $settings->set('impersonate_min_role', 'editor');
        $editor = new User(51, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertTrue(
            $this->service($settings, new Acl())->currentUserCanManage(),
            'the configured minimum role is enough without an ACL grant'
        );

        $author = new User(52, 'author@example.com', 'author');
        $this->users = [$author];
        $this->storage->write($author);
        $this->assertFalse($this->service($settings, new Acl())->currentUserCanManage());
    }

    /** @return array<string, array{mixed}> */
    public static function unusableMinimumRoleSettings(): array
    {
        return [
            'missing' => [null],
            'empty string' => [''],
            'integer' => [123],
            'array' => [['editor']],
            'boolean' => [false],
        ];
    }

    /** @dataProvider unusableMinimumRoleSettings */
    public function testUnusableMinimumRoleSettingFallsBackToGlobalAdmin($configured): void
    {
        $settings = new Settings();
        if ($configured !== null) {
            $settings->set('impersonate_min_role', $configured);
        }
        $acl = new Acl();

        $editor = new User(60, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertFalse($this->service($settings, $acl)->currentUserCanManage());

        $admin = new User(61, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $this->assertTrue($this->service($settings, $acl)->currentUserCanManage());
    }

    public function testNonSettingsObjectIsIgnored(): void
    {
        $admin = new User(70, 'admin@example.com', 'global_admin');
        $editor = new User(71, 'editor@example.com', 'editor');
        $this->users = [$admin, $editor];

        // The constructor accepts a settings object but only stores real Settings,
        // so currentUserCanManage() must fall back to the global_admin default.
        $service = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            new Acl(),
            $this->sessionManager,
            new \stdClass()
        );

        $this->storage->write($editor);
        $this->assertFalse($service->currentUserCanManage());

        $this->storage->write($admin);
        $this->assertTrue($service->currentUserCanManage());
    }

    public function testInvalidConfiguredRoleFallsBackToGlobalAdmin(): void
    {
        $settings = new Settings();
        $settings->set('impersonate_min_role', 'not-a-role');
        $researcher = new User(72, 'researcher@example.com', 'researcher');
        $this->users = [$researcher];
        $this->storage->write($researcher);
        $this->assertFalse($this->service($settings, new Acl())->currentUserCanManage());

        $admin = new User(73, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $this->assertTrue($this->service($settings, new Acl())->currentUserCanManage());
    }

    public function testCanImpersonateRequiresManagePermission(): void
    {
        $editor = new User(80, 'editor@example.com', 'editor');
        $author = new User(81, 'author@example.com', 'author');
        $this->users = [$editor, $author];
        $this->storage->write($editor);

        // No ACL grant and no configured minimum role: editor ranks below global_admin.
        $this->assertFalse($this->service()->canImpersonate($author));
    }

    public function testIsImpersonatingRequiresAnArrayStateWithUserId(): void
    {
        $service = $this->service();
        $container = $this->session();

        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, 'not-an-array');
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['role' => 'global_admin']);
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 0]);
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 'not-an-id']);
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 1]);
        $this->assertTrue($service->isImpersonating());
    }

    public function testGetImpersonatedUserFallsBackToCurrentUser(): void
    {
        $admin = new User(90, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $service = $this->service();
        $this->assertNull($service->getImpersonatedUser(), 'no active impersonation returns null');
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $admin->getId()]);

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => 999]);
        $this->assertSame($admin, $service->getImpersonatedUser());

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => 0]);
        $this->assertSame($admin, $service->getImpersonatedUser());

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, 'not-an-array');
        $this->assertSame($admin, $service->getImpersonatedUser());

        $target = new User(91, 'target@example.com', 'editor');
        $this->users = [$admin, $target];
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => $target->getId()]);
        $this->assertSame($target, $service->getImpersonatedUser());
    }

    public function testStartImpersonationRecordsSessionMetadataAndRegeneratesId(): void
    {
        $service = $this->service();

        $service->startImpersonation($this->target, '127.0.0.1');

        $state = $this->session()->getArrayCopy();
        $this->assertSame($this->admin->getId(), $state[ImpersonationService::SESSION_ORIGINAL]['user_id']);
        $this->assertArrayNotHasKey('role', $state[ImpersonationService::SESSION_ORIGINAL]);
        $this->assertArrayNotHasKey('session_id', $state[ImpersonationService::SESSION_ORIGINAL]);
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T/',
            $state[ImpersonationService::SESSION_ORIGINAL]['started_at']
        );
        $this->assertSame($this->target->getId(), $state[ImpersonationService::SESSION_IMPERSONATED]['user_id']);
        $this->assertArrayHasKey('started_at', $state[ImpersonationService::SESSION_IMPERSONATED]);
        $this->assertSame([true], $this->sessionManager->regenerated);
        $this->assertSame($this->target, $this->storage->read());
    }

    public function testCsrfTokensAreInvalidatedAfterIdentityTransitions(): void
    {
        $service = $this->service();
        $start = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start));

        $service->startImpersonation($this->target, '192.0.2.1');
        $this->assertFalse(
            $service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start),
            'the start token must not survive the identity change'
        );

        $end = $service->getCsrfToken(ImpersonationService::CSRF_END);
        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_END, $end));

        $service->endImpersonation('192.0.2.1');
        $this->assertFalse(
            $service->isCsrfTokenValid(ImpersonationService::CSRF_END, $end),
            'the end token must not survive the identity change'
        );
    }

    public function testAuditLogsSuccessfulStartAndEnd(): void
    {
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $service->startImpersonation($this->target, '192.0.2.1');
        $service->endImpersonation('192.0.2.2');

        $this->assertSame(
            ['impersonation.start', 'impersonation.end'],
            array_column($logger->records, 'message')
        );

        $start = $logger->records[0]['context'];
        $this->assertSame('start', $start['operation']);
        $this->assertSame('success', $start['outcome']);
        $this->assertSame($this->admin->getId(), $start['original_admin_id']);
        $this->assertSame($this->target->getId(), $start['target_user_id']);
        $this->assertSame('global_admin', $start['original_role']);
        $this->assertSame('editor', $start['target_role']);
        $this->assertSame('192.0.2.1', $start['ip']);

        $end = $logger->records[1]['context'];
        $this->assertSame('end', $end['operation']);
        $this->assertSame('success', $end['outcome']);
        $this->assertSame($this->admin->getId(), $end['original_admin_id']);
        $this->assertSame($this->target->getId(), $end['target_user_id']);
        $this->assertSame('192.0.2.2', $end['ip']);
    }

    public function testAuditLogsNestedImpersonationAttempt(): void
    {
        $siteAdmin = new User(5, 'site-admin@example.com', 'site_admin');
        $editor = new User(6, 'editor@example.com', 'editor');
        $this->users = [$this->admin, $siteAdmin, $editor];
        $this->acl->allow('site_admin', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $service->startImpersonation($siteAdmin, '192.0.2.1');
        $logger->records = [];

        try {
            $service->startImpersonation($editor, '192.0.2.2');
            $this->fail('Nested impersonation must be rejected.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'An impersonation session is already active. End it before starting a new one.',
                $exception->getMessage()
            );
        }

        $this->assertCount(1, $logger->records);
        $record = $logger->records[0];
        $this->assertSame('warning', $record['level']);
        $this->assertSame('impersonation.nested_attempt', $record['message']);
        $this->assertSame('nested_session', $record['context']['reason']);
        $this->assertSame($this->admin->getId(), $record['context']['original_admin_id']);
        $this->assertSame($editor->getId(), $record['context']['target_user_id']);
        $this->assertSame('site_admin', $record['context']['current_role']);
        $this->assertSame('editor', $record['context']['target_role']);
    }

    public function testAuditLogsAuthorizationFailureWithActorAndTarget(): void
    {
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation($this->admin, '192.0.2.1');
            $this->fail('Self-impersonation must be rejected.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame(
                'You do not have permission to impersonate this user.',
                $exception->getMessage()
            );
        }

        $record = $logger->records[0];
        $this->assertSame('impersonation.start_denied', $record['message']);
        $this->assertSame('self_impersonation', $record['context']['reason']);
        $this->assertSame($this->admin->getId(), $record['context']['original_admin_id']);
        $this->assertSame($this->admin->getId(), $record['context']['target_user_id']);
    }

    public function testAuditLoggerNeverForwardsSensitiveContext(): void
    {
        $logger = new RecordingLogger();
        $audit = new ImpersonationAuditLogger($logger);

        $audit->info('impersonation.start', [
            'operation' => 'start',
            'ip' => '192.0.2.1',
            'csrf' => 'secret-token',
            'session_id' => 'secret-session',
            'password' => 'secret-password',
            'authorization' => 'Bearer secret',
            'payload' => ['cookie' => 'secret'],
        ]);

        $context = $logger->records[0]['context'];
        $this->assertSame('impersonation.start', $context['event']);
        $this->assertSame('start', $context['operation']);
        $this->assertSame('192.0.2.1', $context['ip']);
        foreach (['csrf', 'session_id', 'password', 'authorization', 'payload'] as $key) {
            $this->assertArrayNotHasKey($key, $context);
        }
        $encoded = json_encode($context);
        $this->assertStringNotContainsString('secret', $encoded);
    }

    public function testAuditLoggerFallsBackToLaminasLevelNames(): void
    {
        $logger = new class {
            public $records = [];
            public function warn($message, array $context = []): void
            {
                $this->records[] = ['warn', $message, $context];
            }
            public function err($message, array $context = []): void
            {
                $this->records[] = ['err', $message, $context];
            }
        };
        $audit = new ImpersonationAuditLogger($logger);

        $audit->warning('warning.event', ['ip' => '192.0.2.1']);
        $audit->error('error.event', ['ip' => '192.0.2.2']);

        $this->assertSame(['warn', 'err'], array_column($logger->records, 0));
        $this->assertSame(['warning.event', 'error.event'], array_column($logger->records, 1));
        $this->assertSame(
            ['event' => 'warning.event', 'ip' => '192.0.2.1'],
            array_intersect_key(
                $logger->records[0][2],
                ['event' => true, 'ip' => true]
            )
        );
    }

    public function testAuditLoggerFailureDoesNotBreakImpersonation(): void
    {
        $logger = new class {
            public function notice($message, array $context = []): void
            {
                throw new \RuntimeException('log backend down');
            }
            public function warning($message, array $context = []): void
            {
                throw new \RuntimeException('log backend down');
            }
        };
        $service = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->acl,
            $this->sessionManager,
            null,
            new ImpersonationAuditLogger($logger)
        );

        $service->startImpersonation($this->target, '192.0.2.1');
        $this->assertSame($this->target, $this->storage->read());
        $this->assertTrue($service->isImpersonating());
    }

    public function testEndImpersonationClearsStateAndRegeneratesId(): void
    {
        $service = $this->service();
        $service->startImpersonation($this->target, '127.0.0.1');

        $service->endImpersonation('127.0.0.1');

        $container = $this->session();
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame([true, true], $this->sessionManager->regenerated);
        $this->assertSame($this->admin, $this->storage->read());
    }

    public function testEndRejectsWhenThereIsNoActiveSession(): void
    {
        $service = $this->service();

        try {
            $service->endImpersonation('127.0.0.1');
            $this->fail('no active session must be rejected');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame('Impersonation session not found.', $exception->getMessage());
        }

        $this->assertSame($this->admin, $this->storage->read());
        $this->assertSame([], $this->sessionManager->regenerated);
    }

    public function testEndInvalidatesSessionWhenOriginalAccountIsMissing(): void
    {
        $this->users = [$this->admin, $this->target];
        $this->storage->write($this->target);
        $service = $this->service();
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 999]);
        $container->offsetSet(
            ImpersonationService::SESSION_IMPERSONATED,
            ['user_id' => $this->target->getId()]
        );

        try {
            $service->endImpersonation('127.0.0.1');
            $this->fail('a deleted original user must be rejected');
        } catch (\RuntimeException $exception) {
            $this->assertSame('The original administrator account no longer exists.', $exception->getMessage());
        }

        $this->assertTrue($this->storage->isEmpty(), 'the invalid impersonation session must be discarded');
        $this->assertSame([true], $this->sessionManager->regenerated);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
    }

    public function testEndInvalidatesSessionWhenOriginalAccountIsInactive(): void
    {
        $this->users = [$this->admin, $this->target];
        $this->admin->setIsActive(false);
        $this->storage->write($this->target);
        $service = $this->service();
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $this->admin->getId()]);

        try {
            $service->endImpersonation('127.0.0.1');
            $this->fail('an inactive original user must not be restored');
        } catch (\RuntimeException $exception) {
            $this->assertSame('The original administrator account is not active.', $exception->getMessage());
        }

        $this->assertTrue($this->storage->isEmpty());
        $this->assertSame([true], $this->sessionManager->regenerated);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
    }

    public function testMalformedImpersonationStateBlocksANewStartWithoutOverwritingIt(): void
    {
        $this->acl->allow('editor', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $editor = new User(8, 'editor@example.com', 'editor');
        $researcher = new User(9, 'researcher@example.com', 'researcher');
        $this->users = [$editor, $researcher];
        $this->storage->write($editor);
        $service = $this->service();
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, 'not-an-array');
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => $editor->getId()]);

        try {
            $service->startImpersonation($researcher, '192.0.2.1');
            $this->fail('Leftover impersonation state must block a new start.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(\RuntimeException::class, get_class($exception));
            $this->assertSame(
                'An impersonation session is already active. End it before starting a new one.',
                $exception->getMessage()
            );
        }

        $this->assertSame('not-an-array', $container->offsetGet(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame(
            ['user_id' => $editor->getId()],
            $container->offsetGet(ImpersonationService::SESSION_IMPERSONATED)
        );
        $this->assertSame($editor, $this->storage->read());
        $this->assertSame([], $this->sessionManager->regenerated);
    }

    public function testEndRejectsMalformedStateWithoutChangingAuthentication(): void
    {
        $this->users = [$this->admin, $this->target];
        $this->storage->write($this->target);
        $service = $this->service();
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => $this->target->getId()]);

        foreach (['not-an-array', ['user_id' => 0], ['user_id' => 'not-an-id']] as $original) {
            $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, $original);
            try {
                $service->endImpersonation('192.0.2.1');
                $this->fail('a malformed original state must be rejected');
            } catch (PermissionDeniedException $exception) {
                $this->assertSame('Impersonation session not found.', $exception->getMessage());
            }
            $this->assertSame($this->target, $this->storage->read());
            $this->assertSame([], $this->sessionManager->regenerated);
            $this->assertSame($original, $container->offsetGet(ImpersonationService::SESSION_ORIGINAL));
        }
    }

    public function testEndRestoresTheOriginalAdminWhenImpersonatedStateIsMalformed(): void
    {
        $this->users = [$this->admin, $this->target];
        $this->storage->write($this->target);
        $service = $this->service();
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $this->admin->getId()]);
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, 'not-an-array');

        $service->endImpersonation('192.0.2.1');

        $this->assertSame($this->admin, $this->storage->read());
        $this->assertSame([true], $this->sessionManager->regenerated);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
    }

    public function testCsrfTokensAreCachedScopedAndSessionIsolated(): void
    {
        $service = $this->service();
        $start = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertSame($start, $service->getCsrfToken(ImpersonationService::CSRF_START));
        $end = $service->getCsrfToken(ImpersonationService::CSRF_END);
        $this->assertNotSame($start, $end);

        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start));
        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_END, $end));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_END, $start));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $end));

        $otherManager = new SessionManager();
        $otherService = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->acl,
            $otherManager
        );
        $otherStart = $otherService->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertNotSame($start, $otherStart);
        $this->assertFalse(
            $otherService->isCsrfTokenValid(ImpersonationService::CSRF_START, $start),
            'a token must not be valid in another session'
        );
        $this->assertTrue($otherService->isCsrfTokenValid(ImpersonationService::CSRF_START, $otherStart));
    }

    /** @return array<string, array{?string}> */
    public static function invalidCsrfTokens(): array
    {
        return [
            'missing' => [null],
            'empty' => [''],
            'incorrect' => ['not-a-token'],
            'zero' => ['0'],
        ];
    }

    /** @dataProvider invalidCsrfTokens */
    public function testCsrfRejectsInvalidTokens(?string $token): void
    {
        $service = $this->service();
        $service->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $token));
    }

    public function testCsrfValidatorIsSessionBackedWithTheConfiguredTimeout(): void
    {
        // The real Laminas\Validator\Csrf is used (laminas-validator comes with the
        // laminas-form dev dependency). Expiry itself is delegated to laminas-session,
        // which is not a dependency of this module, so only the TTL hand-off is asserted.
        $service = $this->service();
        $service->getCsrfToken(ImpersonationService::CSRF_START);

        $method = new \ReflectionMethod(ImpersonationService::class, 'buildCsrfValidator');
        /** @var Csrf $validator */
        $validator = $method->invoke($service, ImpersonationService::CSRF_START);

        $this->assertSame(900, $validator->getTimeout());
        $container = new Container($validator->getSessionName(), $this->sessionManager);
        $this->assertSame(
            900,
            $container->getExpirationSeconds(),
            'the timeout must be delegated to the session container'
        );
    }

    public function testOriginalAdminIsReadFromSession(): void
    {
        $admin = new User(100, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $service = $this->service();
        $container = $this->session();

        $this->assertNull($service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 999]);
        $this->assertNull($service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 0]);
        $this->assertNull($service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $admin->getId()]);
        $this->assertSame($admin, $service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, 'not-an-array');
        $this->assertNull($service->getOriginalAdmin());
    }
}
