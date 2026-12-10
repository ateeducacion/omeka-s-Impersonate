<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Module;
use Impersonate\Service\ImpersonationService;
use Laminas\Authentication\AuthenticationService;
use Laminas\Session\Container;
use Laminas\Session\SessionManager;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;
use Omeka\Permissions\Acl;
use Omeka\Settings\Settings;
use PHPUnit\Framework\TestCase;

/**
 * Behavioral tests for the security-relevant branches of ImpersonationService
 * that survived mutation testing: role ordering, permission gates, session
 * bookkeeping and CSRF token scoping.
 */
final class ImpersonationServiceMutationTest extends TestCase
{
    private InMemoryStorage $storage;
    private AuthenticationService $authenticationService;
    private SessionManager $sessionManager;
    private Acl $acl;
    /** @var User[] */
    private array $users = [];

    protected function setUp(): void
    {
        $this->storage = new InMemoryStorage();
        $this->authenticationService = new AuthenticationService(null, $this->storage);
        $this->acl = new Acl();
        $this->sessionManager = new class extends SessionManager {
            /** @var bool[] */
            public array $regenerated = [];

            public function regenerateId(bool $deleteOldSession = false): void
            {
                $this->regenerated[] = $deleteOldSession;
            }
        };
    }

    private function service(?Settings $settings = null): ImpersonationService
    {
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->method('find')->willReturnCallback(function (string $entity, $id) {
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

        return new ImpersonationService(
            $this->authenticationService,
            $entityManager,
            $this->acl,
            $this->sessionManager,
            $settings
        );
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

    public function testResearcherOutranksAnUnknownRole(): void
    {
        $this->acl->allow('researcher', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $current = new User(30, 'researcher@example.com', 'researcher');
        $unknown = new User(31, 'unknown@example.com', 'no_such_role');
        $this->users = [$current, $unknown];
        $this->storage->write($current);

        $this->assertTrue($this->service()->canImpersonate($unknown));
    }

    public function testConfiguredMinimumRoleUsesInclusiveComparison(): void
    {
        $settings = new Settings();
        $settings->set('impersonate_min_role', 'editor');
        $service = $this->service($settings);

        $editor = new User(40, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertTrue($service->currentUserCanManage(), 'the configured role itself is allowed');

        $author = new User(41, 'author@example.com', 'author');
        $this->users = [$author];
        $this->storage->write($author);
        $this->assertFalse($service->currentUserCanManage());

        $settings->set('impersonate_min_role', 'researcher');
        $researcher = new User(42, 'researcher@example.com', 'researcher');
        $this->users = [$researcher];
        $this->storage->write($researcher);
        $this->assertTrue($service->currentUserCanManage());

        // Non-string settings are ignored, so the global_admin default applies.
        $settings->set('impersonate_min_role', 123);
        $editor = new User(43, 'editor@example.com', 'editor');
        $this->users = [$editor];
        $this->storage->write($editor);
        $this->assertFalse($service->currentUserCanManage());
    }

    public function testNonSettingsObjectIsIgnored(): void
    {
        $admin = new User(50, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);

        // The constructor accepts a settings object but only stores real Settings.
        $service = new ImpersonationService(
            $this->authenticationService,
            $this->createMock(EntityManagerInterface::class),
            $this->acl,
            $this->sessionManager,
            new \stdClass()
        );

        $this->assertSame($admin, $service->currentUser());
    }

    public function testCanImpersonateRequiresManagePermission(): void
    {
        $editor = new User(60, 'editor@example.com', 'editor');
        $author = new User(61, 'author@example.com', 'author');
        $this->users = [$editor, $author];
        $this->storage->write($editor);

        // No ACL grant and no configured minimum role: editor ranks below global_admin.
        $this->assertFalse($this->service()->canImpersonate($author));
    }

    public function testIsImpersonatingRequiresAnArrayStateWithUserId(): void
    {
        $service = $this->service();
        $container = new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);

        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, 'not-an-array');
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['role' => 'global_admin']);
        $this->assertFalse($service->isImpersonating());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 1]);
        $this->assertTrue($service->isImpersonating());
    }

    public function testGetImpersonatedUserFallsBackToCurrentUser(): void
    {
        $admin = new User(70, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $service = $this->service();
        $container = new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);
        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $admin->getId()]);

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => 999]);
        $this->assertSame($admin, $service->getImpersonatedUser());

        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, 'not-an-array');
        $this->assertSame($admin, $service->getImpersonatedUser());

        $target = new User(71, 'target@example.com', 'editor');
        $this->users = [$admin, $target];
        $container->offsetSet(ImpersonationService::SESSION_IMPERSONATED, ['user_id' => $target->getId()]);
        $this->assertSame($target, $service->getImpersonatedUser());
    }

    public function testStartImpersonationRecordsSessionMetadataAndRegeneratesId(): void
    {
        $this->acl->allow('global_admin', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $admin = new User(80, 'admin@example.com', 'global_admin');
        $target = new User(81, 'target@example.com', 'editor');
        $this->users = [$admin, $target];
        $this->storage->write($admin);
        $service = $this->service();

        $service->startImpersonation($target, '127.0.0.1');

        $state = (new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager))->getArrayCopy();
        $this->assertSame($admin->getId(), $state[ImpersonationService::SESSION_ORIGINAL]['user_id']);
        $this->assertSame('global_admin', $state[ImpersonationService::SESSION_ORIGINAL]['role']);
        $this->assertArrayHasKey('session_id', $state[ImpersonationService::SESSION_ORIGINAL]);
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T/',
            $state[ImpersonationService::SESSION_ORIGINAL]['started_at']
        );
        $this->assertSame($target->getId(), $state[ImpersonationService::SESSION_IMPERSONATED]['user_id']);
        $this->assertArrayHasKey('started_at', $state[ImpersonationService::SESSION_IMPERSONATED]);
        $this->assertSame([true], $this->sessionManager->regenerated);
        $this->assertSame($target, $this->storage->read());
    }

    public function testEndImpersonationClearsStateAndRegeneratesId(): void
    {
        $this->acl->allow('global_admin', Module::RESOURCE_NAME, Module::PRIVILEGE_MANAGE);
        $admin = new User(90, 'admin@example.com', 'global_admin');
        $target = new User(91, 'target@example.com', 'editor');
        $this->users = [$admin, $target];
        $this->storage->write($admin);
        $service = $this->service();
        $service->startImpersonation($target, '127.0.0.1');

        $service->endImpersonation('127.0.0.1');

        $container = new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_ORIGINAL));
        $this->assertFalse($container->offsetExists(ImpersonationService::SESSION_IMPERSONATED));
        $this->assertSame([true, true], $this->sessionManager->regenerated);
        $this->assertSame($admin, $this->storage->read());
    }

    public function testEndImpersonationRejectsMissingOrBrokenState(): void
    {
        $admin = new User(100, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $this->storage->write($admin);
        $service = $this->service();
        $container = new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);

        try {
            $service->endImpersonation('127.0.0.1');
            $this->fail('no active session must be rejected');
        } catch (PermissionDeniedException $e) {
            $this->assertSame('Impersonation session not found.', $e->getMessage());
        }

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 999]);
        try {
            $service->endImpersonation('127.0.0.1');
            $this->fail('a deleted original user must be rejected');
        } catch (\RuntimeException $e) {
            $this->assertSame('The original administrator account no longer exists.', $e->getMessage());
        }
    }

    public function testCsrfTokensAreCachedAndScopedToTheirName(): void
    {
        $service = $this->service();
        $start = $service->getCsrfToken(ImpersonationService::CSRF_START);
        $this->assertSame($start, $service->getCsrfToken(ImpersonationService::CSRF_START));
        $end = $service->getCsrfToken(ImpersonationService::CSRF_END);
        $this->assertNotSame($start, $end);

        $this->assertTrue($service->isCsrfTokenValid(ImpersonationService::CSRF_START, $start));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_END, $start));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_START, null));
        $this->assertFalse($service->isCsrfTokenValid(ImpersonationService::CSRF_START, ''));
    }

    public function testOriginalAdminIsReadFromSession(): void
    {
        $admin = new User(110, 'admin@example.com', 'global_admin');
        $this->users = [$admin];
        $service = $this->service();
        $container = new Container(ImpersonationService::SESSION_NAMESPACE, $this->sessionManager);

        $this->assertNull($service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => 999]);
        $this->assertNull($service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, ['user_id' => $admin->getId()]);
        $this->assertSame($admin, $service->getOriginalAdmin());

        $container->offsetSet(ImpersonationService::SESSION_ORIGINAL, 'not-an-array');
        $this->assertNull($service->getOriginalAdmin());
    }
}
