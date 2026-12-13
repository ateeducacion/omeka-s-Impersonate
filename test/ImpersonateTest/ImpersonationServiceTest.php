<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Log\ImpersonationAuditLogger;
use Impersonate\Module;
use Impersonate\Service\ImpersonationService;
use Laminas\Authentication\AuthenticationService;
use Laminas\Authentication\Storage\StorageInterface;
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
    private Settings $settings;
    private InMemoryGrants $grants;
    private Acl $acl;
    private SessionManager $sessionManager;
    private InMemoryStorage $storage;
    private ImpersonationService $service;
    private User $admin;
    private User $target;
    /** @var User[] */
    private array $users = [];
    /** Runs before every EntityManager::find(); throw from it to simulate Doctrine errors. */
    private ?\Closure $findHook = null;

    protected function setUp(): void
    {
        $this->storage = new InMemoryStorage();
        $this->authenticationService = new AuthenticationService(null, $this->storage);

        $this->entityManager = $this->createMock(EntityManagerInterface::class);
        $this->entityManager->method('find')->willReturnCallback(function (string $entity, $id) {
            if ($this->findHook) {
                ($this->findHook)();
            }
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

        $this->settings = new Settings();
        $this->grants = new InMemoryGrants();
        // the roles other modules register, as IsolatedSites does
        $this->acl = new Acl();
        foreach (['site_editor', 'site_manager', 'site_researcher'] as $role) {
            $this->acl->addRole($role);
        }

        $this->sessionManager = new class extends SessionManager {
            /** @var bool[] */
            public array $regenerated = [];

            public function regenerateId(bool $deleteOldSession = true)
            {
                $this->regenerated[] = $deleteOldSession;
                return parent::regenerateId($deleteOldSession);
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

    private function service(?Settings $settings = null): ImpersonationService
    {
        return new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->sessionManager,
            $settings ?? $this->settings,
            null,
            $this->grants,
            $this->acl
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
            $this->sessionManager,
            $settings ?? $this->settings,
            new ImpersonationAuditLogger($logger),
            $this->grants,
            $this->acl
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
        $this->settings->set('impersonate_min_role', 'site_admin');
        $this->storage->write($this->admin);

        $service = $this->service();
        $service->startImpersonation($siteAdmin, '192.0.2.1');

        $this->assertSame($siteAdmin, $this->storage->read());
        $this->assertSame([true], $this->sessionManager->regenerated);

        $session = $this->session();
        $originalBefore = $session->offsetGet(ImpersonationService::SESSION_ORIGINAL);
        $impersonatedBefore = $session->offsetGet(ImpersonationService::SESSION_IMPERSONATED);

        // The impersonated site admin outranks the editor, but no start control
        // may be offered while an impersonation is active.
        $this->assertFalse($service->canImpersonate($editor));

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
        $this->settings->set('impersonate_min_role', $higher);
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
        $this->settings->set('impersonate_min_role', $lower);
        $current = new User(12, 'current@example.com', $lower);
        $target = new User(13, 'target@example.com', $higher);
        $this->users = [$current, $target];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($target));
    }

    public function testEqualRolesCannotImpersonate(): void
    {
        $this->settings->set('impersonate_min_role', 'editor');
        $current = new User(20, 'one@example.com', 'editor');
        $target = new User(21, 'two@example.com', 'editor');
        $this->users = [$current, $target];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($target));
    }

    /**
     * A role neither ranked by this module nor registered in the ACL is never
     * impersonable; a registered custom role, never below global_admin.
     */
    public function testUnknownTargetRoleCannotBeImpersonated(): void
    {
        $this->settings->set('impersonate_min_role', 'researcher');
        $current = new User(30, 'researcher@example.com', 'researcher');
        $unknown = new User(31, 'unknown@example.com', 'no_such_role');
        $this->users = [$current, $unknown];
        $this->storage->write($current);

        $this->assertFalse($this->service()->canImpersonate($unknown));
    }

    /**
     * A role another module registers (IsolatedSites' site_editor, for
     * example) cannot be ranked against Omeka's roles: only global_admin and
     * super may impersonate it, never a site_admin.
     */
    public function testOnlyTopRolesCanImpersonateARegisteredCustomRole(): void
    {
        $custom = new User(34, 'site.editor@example.com', 'site_editor');
        $this->users = [$this->admin, $custom];
        $this->assertTrue($this->service()->canImpersonate($custom));

        $this->settings->set('impersonate_min_role', 'site_admin');
        $siteAdmin = new User(35, 'siteadmin@example.com', 'site_admin');
        $this->users = [$siteAdmin, $custom];
        $this->storage->write($siteAdmin);
        $this->assertFalse($this->service()->canImpersonate($custom));
    }

    public function testAnUnregisteredRoleIsNeverImpersonable(): void
    {
        $missing = new User(36, 'missing@example.com', 'nonexistent_role');
        $this->users = [$this->admin, $missing];
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->canImpersonate($missing));
        try {
            $service->startImpersonation($missing, '127.0.0.1');
            $this->fail('an unregistered role must not be impersonated');
        } catch (PermissionDeniedException $exception) {
        }
        $this->assertSame('unknown_target_role', $logger->records[0]['context']['reason']);
        $this->assertSame($this->admin, $this->storage->read());

        // fail closed: without the ACL no custom role is accepted
        $custom = new User(37, 'site.editor@example.com', 'site_editor');
        $this->users = [$this->admin, $custom];
        $withoutAcl = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->sessionManager,
            $this->settings,
            null,
            $this->grants
        );
        $this->assertFalse($withoutAcl->canImpersonate($custom));
    }

    public function testACustomRoleImpersonationLastsUntilTheAdminReturns(): void
    {
        $custom = new User(38, 'site.manager@example.com', 'site_manager');
        $other = new User(39, 'site.editor@example.com', 'site_editor');
        $this->users = [$this->admin, $custom, $other, $this->target];
        $service = $this->service();

        $service->startImpersonation($custom, '127.0.0.1');
        $this->assertTrue($service->isImpersonating());
        $this->assertSame($custom, $this->storage->read());
        $this->assertFalse($service->enforceSessionInvariants('127.0.0.1'), 'a valid session is left alone');

        // the impersonated role cannot start another impersonation
        $this->assertFalse($service->currentUserCanManage());
        $this->assertFalse($service->canImpersonate($other));
        $this->assertFalse($service->canImpersonate($this->target));

        $service->endImpersonation('127.0.0.1');
        $this->assertFalse($service->isImpersonating());
        $this->assertSame($this->admin, $this->storage->read());
    }

    /**
     * Deactivating the module that registers a role removes it from the ACL:
     * the next request ends an impersonation of that role without restoring.
     */
    public function testAnImpersonationEndsWhenItsCustomRoleIsNoLongerRegistered(): void
    {
        $custom = new User(40, 'site.manager@example.com', 'site_manager');
        $this->users = [$this->admin, $custom];
        $container = $this->activeImpersonation($this->admin, $custom);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);
        $this->assertFalse($service->enforceSessionInvariants('192.0.2.1'));

        $this->acl->removeRole('site_manager');

        $this->assertFalse($service->isImpersonating());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
        $this->assertTerminated($container, $logger, 'unknown_role');
    }

    public function testUnknownCurrentRoleCannotManageEvenWithAnAclGrant(): void
    {
        $this->settings->set('impersonate_min_role', 'no_such_role');
        $unknown = new User(32, 'unknown@example.com', 'no_such_role');
        $this->users = [$unknown];
        $this->storage->write($unknown);

        $service = $this->service();
        $this->assertFalse($service->currentUserCanManage());
        $this->assertFalse($service->canImpersonate($this->target));
    }

    public function testLegacySuperRoleCanManageAboveTheDefaultMinimum(): void
    {
        $super = new User(33, 'super@example.com', 'super');
        $this->users = [$super];
        $this->storage->write($super);

        $this->assertTrue($this->service()->currentUserCanManage(), 'the known hierarchy still applies');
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

    /**
     * Omeka grants site_admin a blanket ACL allow, so only the configured
     * minimum role may decide who manages impersonation.
     */
    public function testSiteAdminCannotImpersonateBelowTheDefaultMinimumRole(): void
    {
        $siteAdmin = new User(50, 'site-admin@example.com', 'site_admin');
        $editor = new User(51, 'editor@example.com', 'editor');
        $this->users = [$siteAdmin, $editor];
        $this->storage->write($siteAdmin);

        $service = $this->service();
        $this->assertFalse($service->currentUserCanManage());
        $this->assertFalse($service->canImpersonate($editor));
        try {
            $service->startImpersonation($editor, '192.0.2.1');
            $this->fail('A site admin must not start below the global_admin minimum.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame($siteAdmin, $this->storage->read());
        }

        $this->settings->set('impersonate_min_role', 'site_admin');
        $this->assertTrue($service->canImpersonate($editor));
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
        $editor = new User(60, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertFalse($this->service($settings)->currentUserCanManage());

        $admin = new User(61, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $this->assertTrue($this->service($settings)->currentUserCanManage());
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
        $this->assertFalse($this->service($settings)->currentUserCanManage());

        $admin = new User(73, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $this->assertTrue($this->service($settings)->currentUserCanManage());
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
        $this->assertFalse($service->isImpersonating(), 'the impersonated user id is required too');

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, $this->bound($this->target));
        $this->assertFalse($service->isImpersonating(), 'the admin is not the impersonated identity');

        $this->storage->write($this->target);
        $this->assertFalse($service->isImpersonating(), 'no server-side record of the impersonation');

        $this->registerActiveSession($this->admin);
        $this->assertTrue($service->isImpersonating());

        $this->storage->clear();
        $this->assertFalse($service->isImpersonating(), 'no identity means no active impersonation');
    }

    public function testGetImpersonatedUserIsTheCurrentIdentityOnlyWhenItMatchesTheSession(): void
    {
        $service = $this->service();
        $this->assertNull($service->getImpersonatedUser(), 'no active impersonation returns null');
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $this->admin->getId()]);

        foreach ([['user_id' => 999], ['user_id' => 0], 'not-an-array'] as $state) {
            $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, $state);
            $this->assertNull($service->getImpersonatedUser());
        }

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, $this->bound($this->target));
        $this->storage->write($this->target);
        $this->registerActiveSession($this->admin);
        $this->assertSame($this->target, $service->getImpersonatedUser());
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
            array_column($logger->records, 'event')
        );
        foreach ($logger->records as $record) {
            // The message itself carries the payload, because Omeka's file log
            // writes only the message.
            $this->assertSame($record['context'], $record['payload']);
            $this->assertSame($record['event'], $record['payload']['event']);
            $this->assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}T/', $record['payload']['timestamp']);
        }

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
        $this->settings->set('impersonate_min_role', 'site_admin');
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
        $this->assertSame('impersonation.nested_attempt', $record['event']);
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
        $this->assertSame('impersonation.start_denied', $record['event']);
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
        $this->assertStringNotContainsString('secret', $logger->records[0]['message']);
        $this->assertSame($context, $logger->records[0]['payload']);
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
        $this->assertStringStartsWith('warning.event {"event":"warning.event",', $logger->records[0][1]);
        $this->assertStringStartsWith('error.event {"event":"error.event",', $logger->records[1][1]);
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
            $this->sessionManager,
            null,
            new ImpersonationAuditLogger($logger),
            $this->grants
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

    /**
     * Puts the session in the state a successful start leaves behind, without
     * going through startImpersonation(), so each invariant can be broken alone.
     */
    private function activeImpersonation(User $original, User $impersonated): Container
    {
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $original->getId()]);
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, $this->bound($impersonated));
        $this->registerActiveSession($original);
        $this->storage->write($impersonated);
        $this->storage->writes = [];
        return $container;
    }

    // Session binding

    public function testStartBindsTheStateToTheRotatedSessionWithoutExposingIt(): void
    {
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);
        $service->startImpersonation($this->target, '192.0.2.1');

        $sessionId = $this->sessionManager->getId();
        $this->assertSame('session-2', $sessionId, 'the binding is taken after the rotation');
        $binding = $this->session()->offsetGet(ImpersonationService::SESSION_IMPERSONATED)
            [ImpersonationService::SESSION_BINDING];
        $this->assertSame(hash('sha256', $sessionId), $binding);
        $this->assertTrue($service->isImpersonating());
        foreach ($logger->records as $record) {
            $this->assertStringNotContainsString($sessionId, $record['message']);
            $this->assertStringNotContainsString($binding, $record['message']);
        }
    }

    /** @return array<string, array{string}> */
    public static function protectedOperations(): array
    {
        return ['next request' => ['request'], 'return to admin' => ['end']];
    }

    /** @dataProvider protectedOperations */
    public function testSessionRotatedOutsideTheServiceTerminatesWithoutRestoring(string $operation): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $container = $this->session();
        // Another component (a login, an authentication module) rotates the ID.
        $this->sessionManager->regenerateId(true);
        $this->sessionManager->regenerated = [];
        $this->storage->writes = [];
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->isImpersonating());
        $this->assertNull($service->getOriginalAdmin());
        $this->runOperation($service, $operation);

        $this->assertTerminated($container, $logger, 'session_mismatch');
    }

    /** @dataProvider protectedOperations */
    public function testIndependentReauthenticationAsTheTargetCannotReachTheAdmin(string $operation): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $container = $this->session();
        // An authentication provider signs the same target in again in a new
        // session, without Omeka's user.login event.
        $this->sessionManager->regenerateId(true);
        $this->storage->write($this->target);
        $this->sessionManager->regenerated = [];
        $this->storage->writes = [];
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->runOperation($service, $operation);

        $this->assertTerminated($container, $logger, 'session_mismatch');
    }

    private function runOperation(ImpersonationService $service, string $operation): void
    {
        if ($operation === 'request') {
            $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
            return;
        }
        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('The administrator must not be restored.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame(
                'The impersonation session is no longer valid. Please sign in again.',
                $exception->getMessage()
            );
        }
    }

    public function testStateCopiedIntoAnotherSessionIsNeverTrusted(): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $copied = $this->sessionManager->getStorage()->getArrayCopy();

        $otherManager = new SessionManager();
        for ($i = 0; $i < 5; $i++) {
            $otherManager->regenerateId(true);
        }
        $otherManager->getStorage()->exchangeArray($copied);
        $logger = new RecordingLogger();
        $service = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $otherManager,
            $this->settings,
            new ImpersonationAuditLogger($logger),
            $this->grants
        );
        $this->storage->writes = [];

        $this->assertFalse($service->isImpersonating());
        $this->assertNull($service->getOriginalAdmin());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
        $this->assertTrue($this->storage->isEmpty());
        $this->assertSame([], $this->storage->writes, 'the admin is never restored');
        $this->assertFalse(
            (new Container(ImpersonationService::SESSION_NAMESPACE, $otherManager))
                ->offsetExists(ImpersonationService::SESSION_ORIGINAL)
        );
        $this->assertSame('session_mismatch', $logger->records[0]['context']['reason']);
        $this->assertNotNull(
            ($this->grants->grants[$this->admin->getId()] ?? null),
            'terminating the copy does not revoke the genuine session'
        );
    }

    /**
     * Each case maps the valid binding to a broken one; null removes the key.
     *
     * @return array<string, array{?\Closure, string}>
     */
    public static function brokenBindings(): array
    {
        return [
            'missing (state created before the binding existed)' => [null, 'session_unbound'],
            'null' => [fn (string $binding) => null, 'session_unbound'],
            'empty' => [fn (string $binding) => '', 'session_unbound'],
            'not a string' => [fn (string $binding) => 123, 'session_unbound'],
            'the raw session id' => [fn (string $binding) => 'session-1', 'session_unbound'],
            'truncated' => [fn (string $binding) => substr($binding, 1), 'session_unbound'],
            'with a prefix' => [fn (string $binding) => 'x' . $binding, 'session_unbound'],
            'upper case' => [fn (string $binding) => strtoupper($binding), 'session_unbound'],
            'another session' => [fn (string $binding) => hash('sha256', 'session-9'), 'session_mismatch'],
        ];
    }

    /** @dataProvider brokenBindings */
    public function testMissingOrMalformedBindingTerminatesOnRequestAndOnEnd(?\Closure $break, string $reason): void
    {
        foreach (['request', 'end'] as $operation) {
            $this->storage->write($this->target);
            $container = $this->activeImpersonation($this->admin, $this->target);
            $state = $container->offsetGet(ImpersonationService::SESSION_IMPERSONATED);
            if ($break === null) {
                unset($state[ImpersonationService::SESSION_BINDING]);
            } else {
                $state[ImpersonationService::SESSION_BINDING] = $break($state[ImpersonationService::SESSION_BINDING]);
            }
            $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, $state);
            $this->sessionManager->regenerated = [];
            $logger = new RecordingLogger();
            $service = $this->serviceWithAudit($logger);

            $this->assertFalse($service->isImpersonating(), $operation);
            $this->runOperation($service, $operation);
            $this->assertTerminated($container, $logger, $reason);
        }
    }

    // Server-side record: stale copies written back by concurrent requests

    /**
     * What a request that read the session before a transition and finished
     * after it leaves behind with Omeka's lock-free database save handler: its
     * stale copy, stored again under the old session ID.
     */
    private function staleCopyService(array $snapshot, string $sessionId, RecordingLogger $logger): ImpersonationService
    {
        $manager = new SessionManager();
        while ($manager->getId() !== $sessionId) {
            $manager->regenerateId(true);
        }
        $manager->getStorage()->exchangeArray($snapshot);
        $this->storage->write($this->target);
        $this->storage->writes = [];
        return new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $manager,
            $this->settings,
            new ImpersonationAuditLogger($logger),
            $this->grants
        );
    }

    public function testStartRecordsTheSessionServerSideAndEndRevokesIt(): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $this->assertSame(
            hash('sha256', $this->sessionManager->getId()),
            ($this->grants->grants[$this->admin->getId()] ?? null)
        );

        $this->service->endImpersonation('192.0.2.1');
        $this->assertSame([], $this->grants->grants);
    }

    /** @return array<string, array{string}> */
    public static function transitionsRacedByAStaleWrite(): array
    {
        return ['return to admin' => ['end'], 'forced termination' => ['terminate']];
    }

    /** @dataProvider transitionsRacedByAStaleWrite */
    public function testStaleCopyWrittenBackAfterATransitionCannotReachTheAdmin(string $transition): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $staleId = $this->sessionManager->getId();
        $snapshot = $this->sessionManager->getStorage()->getArrayCopy();

        if ($transition === 'end') {
            $this->service->endImpersonation('192.0.2.1');
        } else {
            $this->admin->setIsActive(false);
            $this->assertTrue($this->service->enforceSessionInvariants('192.0.2.1'));
            $this->admin->setIsActive(true);
        }

        $logger = new RecordingLogger();
        $stale = $this->staleCopyService($snapshot, $staleId, $logger);
        $this->assertFalse($stale->isImpersonating());
        $this->assertNull($stale->getOriginalAdmin());
        try {
            $stale->endImpersonation('192.0.2.1');
            $this->fail('A stale copy must never restore the administrator.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame([], $this->storage->writes, 'the administrator is never written');
        }
        $this->assertTrue($this->storage->isEmpty(), 'the stale copy is signed out');
        $this->assertSame('impersonation.terminated', $logger->records[0]['event']);
        $this->assertSame('session_revoked', $logger->records[0]['context']['reason']);
    }

    public function testANewerImpersonationSupersedesTheOlderOneWithoutRevokingIt(): void
    {
        $older = $this->activeImpersonation($this->admin, $this->target);
        $newer = hash('sha256', 'session-in-another-browser');
        $this->grants->grant($this->admin->getId(), $newer);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->isImpersonating());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));

        $this->assertTerminated($older, $logger, 'session_revoked');
        $this->assertSame(
            $newer,
            ($this->grants->grants[$this->admin->getId()] ?? null),
            'the newer impersonation keeps its record'
        );
    }

    public function testLoginRevokesTheRecordOfTheDiscardedState(): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        // Omeka's login rotates the session ID before triggering user.login.
        $this->sessionManager->regenerateId(true);
        $this->service->discardImpersonationState();

        $this->assertSame([], $this->grants->grants);
    }

    public function testWithoutGrantsNothingIsTrustedOrStarted(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $service = new ImpersonationService(
            $this->authenticationService,
            $this->entityManager,
            $this->sessionManager,
            $this->settings
        );
        $this->assertFalse($service->isImpersonating());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));

        $this->storage->write($this->admin);
        $this->expectExceptionMessage('Impersonation could not be started. Please sign in again.');
        $service->startImpersonation($this->target, '192.0.2.1');
    }

    public function testStartFailsClosedWhenTheRecordCannotBeWritten(): void
    {
        $this->grants->fail = true;
        try {
            $this->service->startImpersonation($this->target, '192.0.2.1');
            $this->fail('The start must fail.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('Impersonation could not be started. Please sign in again.', $exception->getMessage());
        }
        $this->assertTrue($this->storage->isEmpty());
        $this->assertNotContains($this->target, $this->storage->writes, 'the target identity is never written');
    }

    public function testEndDestroysTheSessionWhenTheRecordCannotBeRevoked(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $this->grants->fail = true;

        try {
            $this->service->endImpersonation('192.0.2.1');
            $this->fail('The end must fail.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('The session could not be invalidated and was destroyed.', $exception->getMessage());
        }
        $this->assertSame([], $this->storage->writes, 'the administrator is never written');
        $this->assertSame(1, $this->sessionManager->destroyed);
    }

    public function testAReturnThatLosesTheRaceForTheGrantIsTerminated(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        // Another request consumes the grant after this one checked it.
        $this->grants = new class extends InMemoryGrants {
            public function consume(int $userId, string $binding): bool
            {
                parent::consume($userId, $binding);
                return parent::consume($userId, $binding);
            }
        };
        $this->registerActiveSession($this->admin);
        $logger = new RecordingLogger();

        try {
            $this->serviceWithAudit($logger)->endImpersonation('192.0.2.1');
            $this->fail('Only the request that consumed the grant may restore the administrator.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame([], $this->storage->writes, 'the administrator is never written');
        }
        $this->assertTerminated($container, $logger, 'session_revoked');
    }

    public function testLogoutRevokesTheGrantWithoutRestoringTheAdministrator(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->storage->clear(); // Omeka clears the identity before user.logout
        $logger = new RecordingLogger();

        $this->serviceWithAudit($logger)->revokeOnLogout('192.0.2.1');

        $this->assertSame([], $this->grants->grants);
        $this->assertSame([], $this->storage->writes, 'the administrator is never written');
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame('impersonation.terminated', $logger->records[0]['event']);
        $this->assertSame(
            ['operation' => 'logout', 'outcome' => 'terminated', 'reason' => 'logout'],
            array_intersect_key($logger->records[0]['context'], array_flip(['operation', 'outcome', 'reason']))
        );
    }

    public function testOrdinaryLogoutIsUntouched(): void
    {
        $this->grants->grant($this->admin->getId(), hash('sha256', 'an impersonation in another browser'));
        $logger = new RecordingLogger();

        $this->serviceWithAudit($logger)->revokeOnLogout('192.0.2.1');

        $this->assertCount(1, $this->grants->grants);
        $this->assertSame([], $this->sessionManager->regenerated);
        $this->assertSame([], $logger->records);
    }

    public function testLoggingOutOfACopyNeverRevokesTheGenuineSession(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $genuine = $this->grants->grants;
        $this->sessionManager->regenerateId(true); // the state now sits in another session

        $this->serviceWithAudit(new RecordingLogger())->revokeOnLogout('192.0.2.1');

        $this->assertSame($genuine, $this->grants->grants);
    }

    public function testLogoutFailsLoudlyWhenTheGrantCannotBeRevoked(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $this->grants->fail = true;
        $logger = new RecordingLogger();

        try {
            $this->serviceWithAudit($logger)->revokeOnLogout('192.0.2.1');
            $this->fail('A failed revocation must not look like a successful logout.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('The session could not be invalidated and was destroyed.', $exception->getMessage());
        }
        $this->assertSame(1, $this->sessionManager->destroyed);
        $this->assertSame([], $this->storage->writes, 'the administrator is never written');
        $this->assertSame('failed', $logger->records[0]['context']['outcome']);
    }

    // Failure injection: cleanup always wins over auditing

    public function testStartCleansUpBeforeAuditingAndWithoutDatabaseLookups(): void
    {
        $this->storage->failWrites = true;
        $this->findHook = function () {
            throw new \RuntimeException('SQLSTATE[HY000] secret-dsn');
        };
        $logger = new RecordingLogger();
        $stateAtAudit = [];
        $logger->beforeRecord = function () use (&$stateAtAudit) {
            $stateAtAudit[] = [$this->storage->isEmpty(), $this->session()->getArrayCopy()];
        };
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation($this->target, '192.0.2.1');
            $this->fail('The failed transition must be reported.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('Impersonation could not be started. Please sign in again.', $exception->getMessage());
        }

        $this->assertSame([[true, []]], $stateAtAudit, 'signed out and state cleared before the audit');
        $this->assertSame([true, true], $this->sessionManager->regenerated);
        $this->assertSame('impersonation.start_failed', $logger->records[0]['event']);
        $this->assertSame('transition_failed', $logger->records[0]['context']['reason']);
        $this->assertSame('global_admin', $logger->records[0]['context']['original_role'], 'from memory');
        $this->assertStringNotContainsString('secret-dsn', $logger->records[0]['message']);
        $this->assertStringNotContainsString('unavailable', $logger->records[0]['message']);
    }

    public function testCleanupStillRunsWhenTheAuditLoggerFails(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->target->setIsActive(false);
        $logger = new RecordingLogger();
        $logger->beforeRecord = function () {
            throw new \RuntimeException('log disk full');
        };
        $service = $this->serviceWithAudit($logger);

        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));

        $this->assertTrue($this->storage->isEmpty());
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame([true], $this->sessionManager->regenerated);
    }

    public function testDatabaseFailureDuringRevalidationTerminates(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->findHook = function () {
            throw new \RuntimeException('SQLSTATE[HY000] secret-dsn');
        };
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->isImpersonating());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));

        $this->assertTerminated($container, $logger, 'revalidation_failed');
        $this->assertStringNotContainsString('secret-dsn', $logger->records[0]['message']);
    }

    public function testAuthenticationStorageFailureDuringRevalidationTerminates(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->storage->failReads = true;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'), 'treated as signed out');

        $this->storage->failReads = false;
        $this->assertTerminated($container, $logger, 'revalidation_failed');
        $this->assertArrayNotHasKey('current_role', $logger->records[0]['context'], 'best-effort context');
    }

    public function testEndDestroysTheSessionWhenRestoreAndCleanupBothFail(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $this->storage->failWrites = true;
        $this->storage->failClears = true;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('The failure must propagate so the request stops.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('The session could not be invalidated and was destroyed.', $exception->getMessage());
        }

        $this->assertSame(1, $this->sessionManager->destroyed);
        $this->assertSame([], $this->storage->writes, 'the admin was never written');
        $this->assertSame('impersonation.restore_failed', $logger->records[0]['event'], 'audited even so');
    }

    public function testDatabaseFailureWhileRestoringSignsOut(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $finds = 0;
        $this->findHook = function () use (&$finds) {
            if (++$finds > 1) {
                throw new \RuntimeException('SQLSTATE[HY000] secret-dsn');
            }
        };
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('The failed restore must be reported.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'The administrator session could not be restored. Please sign in again.',
                $exception->getMessage()
            );
        }

        $this->assertTrue($this->storage->isEmpty());
        $this->assertSame([], $this->storage->writes);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame('impersonation.restore_failed', $logger->records[0]['event']);
    }

    public function testOriginalAccountDeletedDuringTheRestoreIsNeverWritten(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $finds = 0;
        $this->findHook = function () use (&$finds) {
            if (++$finds > 1) {
                $this->users = [$this->target];
            }
        };

        try {
            $this->service()->endImpersonation('192.0.2.1');
            $this->fail('The missing account must be reported.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'The administrator session could not be restored. Please sign in again.',
                $exception->getMessage()
            );
        }

        $this->assertSame([], $this->storage->writes, 'nothing, not even null, is written as the identity');
        $this->assertTrue($this->storage->isEmpty());
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
    }

    public function testNestedAttemptIsRejectedEvenWhenTheAuditLookupFails(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $this->findHook = function () {
            throw new \RuntimeException('SQLSTATE[HY000] secret-dsn');
        };
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation(new User(5, 'researcher@example.com', 'researcher'), '192.0.2.1');
            $this->fail('A nested start must be rejected.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'An impersonation session is already active. End it before starting a new one.',
                $exception->getMessage()
            );
        }

        $this->assertSame($this->target, $this->storage->read());
        $this->assertSame('impersonation.nested_attempt', $logger->records[0]['event']);
        $this->assertArrayNotHasKey('original_role', $logger->records[0]['context']);
    }

    /** The server-side record startImpersonation() keeps for the current session. */
    private function registerActiveSession(User $original): void
    {
        $this->grants->grant($original->getId(), hash('sha256', $this->sessionManager->getId()));
    }

    /** Impersonated state bound to the current session, as startImpersonation() writes it. */
    private function bound(User $impersonated): array
    {
        return [
            'user_id' => $impersonated->getId(),
            ImpersonationService::SESSION_BINDING => hash('sha256', $this->sessionManager->getId()),
        ];
    }

    private function assertTerminated(Container $container, RecordingLogger $logger, string $reason): void
    {
        $this->assertTrue($this->storage->isEmpty(), 'the user must be signed out');
        $this->assertNotContains($this->admin, $this->storage->writes, 'the admin must never be restored');
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame([true], $this->sessionManager->regenerated, 'the session ID must rotate');
        $this->assertSame('impersonation.terminated', $logger->records[0]['event']);
        $this->assertSame($reason, $logger->records[0]['context']['reason']);
    }

    /** @return array<string, array{callable, string}> */
    public static function brokenInvariants(): array
    {
        return [
            'original account deleted' => [function (self $test) {
                $test->users = [$test->target];
            }, 'original_account_missing'],
            'original account deactivated' => [function (self $test) {
                $test->admin->setIsActive(false);
            }, 'original_account_inactive'],
            'impersonated account deactivated' => [function (self $test) {
                $test->target->setIsActive(false);
            }, 'target_inactive'],
            'original demoted below the minimum role' => [function (self $test) {
                $test->admin->setRole('site_admin');
            }, 'original_below_minimum'],
            'minimum role raised above the original' => [function (self $test) {
                $test->admin->setRole('site_admin');
                $test->settings->set('impersonate_min_role', 'site_admin');
                $test->target->setRole('site_admin');
            }, 'insufficient_privilege'],
            'target promoted to the original role' => [function (self $test) {
                $test->target->setRole('global_admin');
            }, 'insufficient_privilege'],
            'target promoted above the original' => [function (self $test) {
                $test->target->setRole('super');
            }, 'insufficient_privilege'],
            'original role no longer recognized' => [function (self $test) {
                $test->admin->setRole('retired_role');
            }, 'unknown_role'],
            'impersonated role no longer recognized' => [function (self $test) {
                $test->target->setRole('retired_role');
            }, 'unknown_role'],
            // only global_admin and super outrank a role this module cannot rank
            'impersonated custom role and the original only a site admin' => [function (self $test) {
                $test->settings->set('impersonate_min_role', 'site_admin');
                $test->admin->setRole('site_admin');
                $test->target->setRole('site_editor');
            }, 'insufficient_privilege'],
            'another identity signed in' => [function (self $test) {
                $test->storage->write(new User(3, 'other@example.com', 'researcher'));
            }, 'identity_mismatch'],
            'only the original half of the state' => [function (self $test) {
                $test->session()->offsetUnset(ImpersonationService::SESSION_IMPERSONATED);
            }, 'malformed_state'],
            'only the impersonated half of the state' => [function (self $test) {
                $test->session()->offsetUnset(ImpersonationService::SESSION_ORIGINAL);
            }, 'malformed_state'],
        ];
    }

    /** @dataProvider brokenInvariants */
    public function testEachRequestTerminatesAnImpersonationThatBreaksAnInvariant(
        callable $break,
        string $reason
    ): void {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);
        $this->assertFalse($service->enforceSessionInvariants('192.0.2.1'), 'a valid session is left alone');
        $this->assertTrue($service->isImpersonating());
        $end = $service->getCsrfToken(ImpersonationService::CSRF_END);

        $break($this);
        $this->assertFalse($service->isImpersonating());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));

        $this->assertTerminated($container, $logger, $reason);
        $this->assertSame('revalidate', $logger->records[0]['context']['operation']);
        // The context collected before the cleanup reaches the audit record.
        $context = $logger->records[0]['context'];
        $this->assertArrayHasKey('current_user_id', $context);
        $this->assertSame($this->admin->getId(), $context['original_admin_id'] ?? $this->admin->getId());
        $this->assertSame($this->target->getId(), $context['target_user_id'] ?? $this->target->getId());
        $this->assertFalse(
            $service->isCsrfTokenValid(ImpersonationService::CSRF_END, $end),
            'a terminated session must not keep a usable end token'
        );
    }

    /** @dataProvider brokenInvariants */
    public function testEndTerminatesInsteadOfRestoringWhenAnInvariantIsBroken(
        callable $break,
        string $reason
    ): void {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);
        $break($this);

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('A broken impersonation must not be ended by restoring the admin.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame(
                'The impersonation session is no longer valid. Please sign in again.',
                $exception->getMessage()
            );
        }

        $this->assertTerminated($container, $logger, $reason);
        $this->assertSame('end', $logger->records[0]['context']['operation']);
    }

    public function testStateWithoutAnIdentityIsDiscardedWithoutASignOutRedirect(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->storage->clear();
        $logger = new RecordingLogger();

        $this->assertFalse($this->serviceWithAudit($logger)->enforceSessionInvariants('192.0.2.1'));

        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame('identity_mismatch', $logger->records[0]['context']['reason']);
    }

    /**
     * After the impersonated account loses its session identity, an
     * independent sign-in as that same account must not revive the state.
     */
    public function testStaleStateCannotBecomeValidAgainAfterReauthentication(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $service = $this->service();

        $this->storage->clear();
        $service->enforceSessionInvariants('192.0.2.1');
        $this->storage->write($this->target);

        $this->assertFalse($service->isImpersonating());
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('The target must not be able to return to the admin account.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame('Impersonation session not found.', $exception->getMessage());
        }
        $this->assertSame($this->target, $this->storage->read());
    }

    public function testRequestsWithoutImpersonationStateAreLeftAlone(): void
    {
        $logger = new RecordingLogger();
        $this->assertFalse($this->serviceWithAudit($logger)->enforceSessionInvariants('192.0.2.1'));
        $this->assertSame($this->admin, $this->storage->read());
        $this->assertSame([], $this->sessionManager->regenerated);
        $this->assertSame([], $logger->records);
    }

    /** @return array<string, array{mixed}> */
    public static function malformedUserIds(): array
    {
        return [
            'zero' => [0],
            'negative' => [-1],
            'numeric string' => ['1'],
            'float' => [1.0],
            'boolean' => [true],
            'array' => [[1]],
            'object' => [new \stdClass()],
            'null' => [null],
        ];
    }

    /** @dataProvider malformedUserIds */
    public function testMalformedOriginalUserIdTerminatesTheSession($userId): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $userId]);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->isImpersonating());
        $this->assertNull($service->getOriginalAdmin());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
        $this->assertTerminated($container, $logger, 'malformed_state');
    }

    /** @dataProvider malformedUserIds */
    public function testMalformedImpersonatedUserIdTerminatesTheSession($userId): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => $userId]);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->isImpersonating());
        $this->assertNull($service->getImpersonatedUser());
        $this->assertTrue($service->enforceSessionInvariants('192.0.2.1'));
        $this->assertTerminated($container, $logger, 'malformed_state');
    }

    public function testIdenticalOriginalAndImpersonatedIdsAreMalformed(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $this->target->getId()]);
        $logger = new RecordingLogger();

        $this->assertTrue($this->serviceWithAudit($logger)->enforceSessionInvariants('192.0.2.1'));
        $this->assertTerminated($container, $logger, 'malformed_state');
    }

    public function testStartAbortsWithoutChangesWhenTheSessionIdCannotRotate(): void
    {
        $this->sessionManager->failRegeneration = true;
        $this->storage->writes = [];
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation($this->target, '192.0.2.1');
            $this->fail('An unrotated session must not carry the new identity.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'The session could not be secured, so impersonation was not started.',
                $exception->getMessage()
            );
        }

        $this->assertSame($this->admin, $this->storage->read());
        $this->assertSame([], $this->storage->writes);
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame('session_rotation_failed', $logger->records[0]['context']['reason']);
    }

    public function testStartSignsOutWhenTheIdentityCannotBeWritten(): void
    {
        $this->storage->failWrites = true;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation($this->target, '192.0.2.1');
            $this->fail('A half-applied start must not survive.');
        } catch (\RuntimeException $exception) {
            $this->assertSame('Impersonation could not be started. Please sign in again.', $exception->getMessage());
        }

        $this->assertTrue($this->storage->isEmpty());
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame('transition_failed', $logger->records[0]['context']['reason']);
        $this->assertSame([true, true], $this->sessionManager->regenerated);
    }

    public function testEndNeverExposesTheAdminWhenTheSessionIdCannotRotate(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->sessionManager->failRegeneration = true;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('The admin must not be restored into an unrotated session.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'The session could not be invalidated and was destroyed.',
                $exception->getMessage()
            );
        }

        $this->assertSame([], $this->storage->writes, 'the admin identity was never written');
        $this->assertTrue($this->storage->isEmpty());
        $this->assertSame(1, $this->sessionManager->destroyed, 'the session is destroyed as a last resort');
        $this->assertSame(
            ['send_expire_cookie' => true, 'clear_storage' => true],
            $this->sessionManager->destroyOptions,
            'the browser must drop the cookie and the session data must be wiped'
        );
        $this->assertSame('impersonation.restore_failed', $logger->records[0]['event']);
        $this->assertSame('transition_failed', $logger->records[0]['context']['reason']);
    }

    public function testEndSignsOutWhenTheAdminCannotBeWritten(): void
    {
        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->storage->failWrites = true;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('A failed restore must sign out.');
        } catch (\RuntimeException $exception) {
            $this->assertSame(
                'The administrator session could not be restored. Please sign in again.',
                $exception->getMessage()
            );
        }

        $this->assertTrue($this->storage->isEmpty());
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame([true, true], $this->sessionManager->regenerated);
        $this->assertSame('impersonation.restore_failed', $logger->records[0]['event']);
    }

    public function testEndRotatesTheSessionBeforeWritingTheAdmin(): void
    {
        $this->activeImpersonation($this->admin, $this->target);
        $before = $this->sessionManager->getId();
        $spy = new class ($this->storage, $this->sessionManager) implements StorageInterface {
            public ?string $idAtWrite = null;
            private InMemoryStorage $inner;
            private SessionManager $manager;
            public function __construct(InMemoryStorage $inner, SessionManager $manager)
            {
                $this->inner = $inner;
                $this->manager = $manager;
            }
            public function isEmpty(): bool
            {
                return $this->inner->isEmpty();
            }
            public function read()
            {
                return $this->inner->read();
            }
            public function write($contents): void
            {
                $this->idAtWrite = $this->manager->getId();
                $this->inner->write($contents);
            }
            public function clear(): void
            {
                $this->inner->clear();
            }
        };
        $this->authenticationService = new AuthenticationService(null, $spy);

        $this->service()->endImpersonation('192.0.2.1');

        $this->assertSame($this->admin, $this->storage->read());
        $this->assertNotNull($spy->idAtWrite);
        $this->assertNotSame($before, $spy->idAtWrite, 'the admin is written only into a rotated session');
    }

    public function testAccessDeniedByTheAclIsAudited(): void
    {
        $editor = new User(8, 'editor@example.com', 'editor');
        $this->storage->write($editor);
        $logger = new RecordingLogger();

        $this->serviceWithAudit($logger)->recordAccessDenied('start', '192.0.2.1');

        $this->assertSame('impersonation.start_denied', $logger->records[0]['event']);
        $this->assertSame('acl_denied', $logger->records[0]['context']['reason']);
        $this->assertSame(8, $logger->records[0]['context']['current_user_id']);
        $this->assertSame('editor', $logger->records[0]['context']['current_role']);
    }

    public function testMalformedImpersonationStateBlocksANewStartWithoutOverwritingIt(): void
    {
        $this->settings->set('impersonate_min_role', 'editor');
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

    /** @return array<string, array{mixed, ?int}> */
    public static function foreignImpersonationStates(): array
    {
        return [
            'malformed impersonated state' => ['not-an-array', 2],
            'another user logged in after the impersonated one' => [['user_id' => 2], 3],
            'no identity left in the session' => [['user_id' => 2], null],
        ];
    }

    /**
     * Leftover state (for example after the impersonated account was
     * deactivated and someone else logged in) must never restore the admin.
     *
     * @dataProvider foreignImpersonationStates
     */
    public function testEndRefusesWhenTheCurrentIdentityIsNotTheImpersonatedUser(
        $impersonatedState,
        ?int $currentUserId
    ): void {
        $other = new User(3, 'other@example.com', 'researcher');
        $this->users = [$this->admin, $this->target, $other];
        $this->storage->clear();
        if ($currentUserId !== null) {
            $this->storage->write($currentUserId === 3 ? $other : $this->target);
        }
        $this->storage->writes = [];
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);
        $container = $this->session();
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $this->admin->getId()]);
        $container->offsetSet(
            ImpersonationService::SESSION_IMPERSONATED,
            is_array($impersonatedState) ? $impersonatedState + $this->bound($this->target) : $impersonatedState
        );

        try {
            $service->endImpersonation('192.0.2.1');
            $this->fail('A foreign identity must not be restored to the original admin.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame(
                'The impersonation session is no longer valid. Please sign in again.',
                $exception->getMessage()
            );
        }

        $this->assertTrue($this->storage->isEmpty(), 'whoever holds the session is signed out');
        $this->assertNotContains($this->admin, $this->storage->writes);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame('impersonation.terminated', $logger->records[0]['event']);
        $this->assertSame(
            $impersonatedState === 'not-an-array' ? 'malformed_state' : 'identity_mismatch',
            $logger->records[0]['context']['reason']
        );
    }

    public function testEqualRoleRejectionIsAuditedAsInsufficientPrivilege(): void
    {
        $peer = new User(7, 'other-admin@example.com', 'global_admin');
        $this->users[] = $peer;
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        try {
            $service->startImpersonation($peer, '192.0.2.1');
            $this->fail('An equal-role target must be rejected.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame('impersonation.start_denied', $logger->records[0]['event']);
            $this->assertSame('insufficient_privilege', $logger->records[0]['context']['reason']);
        }
    }

    public function testInactiveUserCannotBeImpersonated(): void
    {
        $this->target->setIsActive(false);
        $logger = new RecordingLogger();
        $service = $this->serviceWithAudit($logger);

        $this->assertFalse($service->canImpersonate($this->target));
        try {
            $service->startImpersonation($this->target, '192.0.2.1');
            $this->fail('An inactive target must be rejected.');
        } catch (PermissionDeniedException $exception) {
            $this->assertSame($this->admin, $this->storage->read());
        }

        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertSame('target_inactive', $logger->records[0]['context']['reason']);
    }

    public function testDiscardImpersonationStateKeepsTheIdentity(): void
    {
        $this->service->startImpersonation($this->target, '192.0.2.1');
        $end = $this->service->getCsrfToken(ImpersonationService::CSRF_END);
        $this->service->discardImpersonationState();

        $this->assertFalse(
            $this->service->isCsrfTokenValid(ImpersonationService::CSRF_END, $end),
            'tokens issued to the previous identity must not survive a login'
        );
        $this->assertSame($this->target, $this->storage->read());
        $this->assertFalse($this->service->isImpersonating());
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($this->session()->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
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

    public function testOriginalAdminIsOnlyExposedForAValidImpersonation(): void
    {
        $service = $this->service();
        $this->assertNull($service->getOriginalAdmin());

        $container = $this->activeImpersonation($this->admin, $this->target);
        $this->assertSame($this->admin, $service->getOriginalAdmin());

        foreach ([['user_id' => 999], ['user_id' => 0], 'not-an-array'] as $state) {
            $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, $state);
            $this->assertNull($service->getOriginalAdmin());
        }
    }
}
