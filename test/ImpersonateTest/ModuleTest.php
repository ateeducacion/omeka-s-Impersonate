<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Module;
use Impersonate\Service\ImpersonationService;
use Laminas\EventManager\Event;
use Laminas\EventManager\SharedEventManagerInterface;
use Laminas\Http\PhpEnvironment\Request;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceManager;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Entity\User;
use Omeka\Settings\Settings;
use PHPUnit\Framework\TestCase;

final class ModuleTest extends TestCase
{
    private function event(
        ImpersonationService $service,
        ?User $target = null,
        string $route = 'admin/user',
        array $query = ['login_as' => '2'],
        string $path = '/omeka/admin/user',
        string $method = 'GET'
    ): MvcEvent {
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->method('find')->willReturn($target);
        $services = new ServiceManager(['services' => [
            ImpersonationService::class => $service,
            'Omeka\EntityManager' => $entityManager,
        ]]);
        $request = new Request();
        $request->query = $query;
        $request->path = $path;
        $request->method = $method;
        $event = new MvcEvent();
        $event->application = new class ($services, $request) {
            private $services;
            public $request;
            public $calls = [];
            public function __construct($services, $request)
            {
                $this->services = $services;
                $this->request = $request;
            }
            public function getServiceManager()
            {
                return $this->services;
            }
            public function getRequest()
            {
                return $this->request;
            }
            public function getEventManager()
            {
                return $this;
            }
            public function attach(...$args)
            {
                $this->calls[] = $args;
            }
        };
        $event->routeMatch = $this->routeMatch($route);
        return $event;
    }

    private function routeMatch(string $route)
    {
        return new class ($route) {
            private $route;
            public function __construct($route)
            {
                $this->route = $route;
            }
            public function getMatchedRouteName()
            {
                return $this->route;
            }
        };
    }

    public function testLoginAsStartsSessionAndPreservesInstallationPrefix(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $target = new User(2, 'a@example.org', 'author');
        $service->expects($this->once())->method('startImpersonation')->with($target, '192.0.2.1');
        $event = $this->event($service, $target);
        $event->application->request->server = ['HTTP_X_FORWARDED_FOR' => '192.0.2.1, 192.0.2.2'];
        (new Module())->handleLoginAsParam($event);
        $this->assertSame(302, $event->response->status);
        $this->assertSame('/omeka/admin', $event->response->headers['Location']);
        $this->assertTrue($event->stopped);
    }

    public function testLoginAsIgnoresIneligibleRequests(): void
    {
        $cases = ['no-route', 'public', 'missing', 'invalid', 'denied',
            'active', 'missing-user', 'equal-role', 'failure'];
        foreach ($cases as $case) {
            $service = $this->createMock(ImpersonationService::class);
            $service->method('currentUserCanManage')->willReturn($case !== 'denied');
            $service->method('isImpersonating')->willReturn($case === 'active');
            $service->method('canImpersonate')->willReturn($case !== 'equal-role');
            if ($case === 'failure') {
                $service->method('startImpersonation')->willThrowException(new \RuntimeException('Failure'));
            } else {
                $service->expects($this->never())->method('startImpersonation');
            }
            $target = $case === 'missing-user' ? null : new User(2, 'a@example.org', 'author');
            $event = $this->event($service, $target, $case === 'public' ? 'site' : 'admin');
            if ($case === 'no-route') {
                $event->routeMatch = null;
            }
            if ($case === 'missing') {
                $event->application->request->query = [];
            }
            if ($case === 'invalid') {
                $event->application->request->query = ['login_as' => '-1'];
            }
            (new Module())->handleLoginAsParam($event);
            $this->assertFalse($event->stopped, $case);
            $this->assertNull($event->response, $case);
        }
    }

    public function testLoginAsRequiresAPositiveIdentifier(): void
    {
        $target = new User(2, 'target@example.org', 'author');

        $rejected = $this->createMock(ImpersonationService::class);
        $rejected->method('currentUserCanManage')->willReturn(true);
        $rejected->method('canImpersonate')->willReturn(true);
        $rejected->expects($this->never())->method('startImpersonation');
        (new Module())->handleLoginAsParam($this->event($rejected, $target, 'admin', ['login_as' => '0']));

        $accepted = $this->createMock(ImpersonationService::class);
        $accepted->method('currentUserCanManage')->willReturn(true);
        $accepted->method('canImpersonate')->willReturn(true);
        $accepted->expects($this->once())->method('startImpersonation')->with($target, '192.0.2.1');
        $event = $this->event($accepted, $target, 'admin', ['login_as' => '1']);
        $event->application->request->server = ['REMOTE_ADDR' => '192.0.2.1'];
        (new Module())->handleLoginAsParam($event);
        $this->assertSame(302, $event->response->status);
    }

    /** @return array<string, array{string}> */
    public static function nonPostMethods(): array
    {
        return [
            'GET' => ['GET'],
            'HEAD' => ['HEAD'],
            'PUT' => ['PUT'],
            'PATCH' => ['PATCH'],
            'DELETE' => ['DELETE'],
        ];
    }

    /** @return array<string, array{string}> */
    public static function allMethods(): array
    {
        return self::nonPostMethods() + ['POST' => ['POST']];
    }

    /**
     * SECURITY: the end shortcut is guarded by !isPost(), not by an explicit GET
     * check, so HEAD, PUT, PATCH and DELETE also end the impersonation without a
     * CSRF token. This documents current behavior; a separate fix must require
     * POST plus CSRF validation for every state-changing operation.
     *
     * @dataProvider nonPostMethods
     * @group security
     */
    public function testEndShortcutCurrentlyAcceptsEveryNonPostMethod(string $method): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($this->once())->method('endImpersonation')->with('192.0.2.3');

        $event = $this->event($service, null, 'admin', [], '/omeka/admin/impersonate/end', $method);
        $event->application->request->server = ['REMOTE_ADDR' => '192.0.2.3'];
        (new Module())->handleLoginAsParam($event);

        $this->assertSame(302, $event->response->status);
        $this->assertSame('/omeka/admin', $event->response->headers['Location']);
        $this->assertTrue($event->stopped);
    }

    public function testEndShortcutDoesNotHandlePost(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($this->never())->method('endImpersonation');

        $event = $this->event($service, null, 'admin', [], '/omeka/admin/impersonate/end', 'POST');
        (new Module())->handleLoginAsParam($event);

        $this->assertNull($event->response);
        $this->assertFalse($event->stopped);
    }

    /**
     * SECURITY: the login_as shortcut has no HTTP method check and no CSRF
     * token, so every method, including POST, starts an impersonation. This
     * documents current behavior pending a POST + CSRF-only production fix.
     *
     * @dataProvider allMethods
     * @group security
     */
    public function testLoginAsShortcutCurrentlyStartsImpersonationForEveryMethod(string $method): void
    {
        $target = new User(2, 'target@example.org', 'author');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with($target, '192.0.2.1');

        $event = $this->event($service, $target, 'admin', ['login_as' => '2'], '/omeka/admin/user', $method);
        $event->application->request->server = ['REMOTE_ADDR' => '192.0.2.1'];
        (new Module())->handleLoginAsParam($event);

        $this->assertSame(302, $event->response->status);
        $this->assertSame('/omeka/admin', $event->response->headers['Location']);
        $this->assertTrue($event->stopped);
    }

    /** @return array<string, array{string, bool}> */
    public static function endPaths(): array
    {
        return [
            'exact path' => ['/omeka/admin/impersonate/end', true],
            'trailing slash' => ['/omeka/admin/impersonate/end/', true],
            'nested path' => ['/omeka/admin/impersonate/end/extra', false],
        ];
    }

    /** @dataProvider endPaths */
    public function testEndShortcutMatchesOnlyTheExactPath(string $path, bool $expected): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($expected ? $this->once() : $this->never())->method('endImpersonation');

        $event = $this->event($service, null, 'admin', [], $path);
        (new Module())->handleLoginAsParam($event);

        if ($expected) {
            $this->assertSame(302, $event->response->status);
            $this->assertTrue($event->stopped);
        } else {
            $this->assertNull($event->response);
            $this->assertFalse($event->stopped);
        }
    }

    public function testEndShortcutDoesNotContinueIntoTheLoginAsFlow(): void
    {
        $target = new User(2, 'target@example.org', 'author');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturnOnConsecutiveCalls(true, false);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $service->expects($this->once())->method('endImpersonation');
        $service->expects($this->never())->method('startImpersonation');

        $event = $this->event($service, $target, 'admin', ['login_as' => '2'], '/omeka/admin/impersonate/end');
        (new Module())->handleLoginAsParam($event);

        $this->assertSame(302, $event->response->status);
        $this->assertTrue($event->stopped);
    }

    public function testEndShortcutTreatsARequestWithoutIsPostAsGet(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($this->once())->method('endImpersonation')->with('unknown');

        $event = $this->event($service, null, 'admin', [], '/omeka/admin/impersonate/end');
        $event->application->request = new class {
            public $query = [];
            public function getQuery($key, $default = null)
            {
                return $this->query[$key] ?? $default;
            }
            public function getUri()
            {
                return $this;
            }
            public function getPath()
            {
                return '/omeka/admin/impersonate/end';
            }
        };
        (new Module())->handleLoginAsParam($event);

        $this->assertSame(302, $event->response->status);
        $this->assertTrue($event->stopped);
    }

    public function testForwardedAddressIsTrimmedAndTheFirstEntryWins(): void
    {
        $target = new User(2, 'target@example.org', 'author');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with($target, '192.0.2.9');

        $event = $this->event($service, $target);
        $event->application->request->server = [
            'HTTP_X_FORWARDED_FOR' => ' 192.0.2.9 , 192.0.2.10',
            'REMOTE_ADDR' => '10.0.0.1',
        ];
        (new Module())->handleLoginAsParam($event);
    }

    public function testSingleForwardedAddressDoesNotFallBackToRemoteAddr(): void
    {
        $target = new User(2, 'target@example.org', 'author');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with($target, '192.0.2.9');

        $event = $this->event($service, $target);
        $event->application->request->server = [
            'HTTP_X_FORWARDED_FOR' => '192.0.2.9',
            'REMOTE_ADDR' => '10.0.0.1',
        ];
        (new Module())->handleLoginAsParam($event);
    }

    public function testBootstrapRegistersResourceAndBothRequestListenersAtPriority100(): void
    {
        $event = $this->event($this->createMock(ImpersonationService::class));
        $acl = new class {
            public $resource;
            public $added = 0;
            public function hasResource($resource)
            {
                return false;
            }
            public function addResource($resource)
            {
                $this->resource = $resource;
                $this->added++;
            }
        };
        $event->application->getServiceManager()->setService('Omeka\Acl', $acl);

        $module = new Module();
        $module->onBootstrap($event);

        $this->assertSame('impersonate', $acl->resource);
        $this->assertSame(1, $acl->added);
        $calls = $event->application->calls;
        $this->assertCount(2, $calls);
        $this->assertSame('route', $calls[0][0]);
        $this->assertSame('dispatch', $calls[1][0]);
        foreach ($calls as $call) {
            $this->assertSame([$module, 'handleLoginAsParam'], $call[1]);
            $this->assertSame(100, $call[2]);
        }
        $this->assertSame($event->application->getServiceManager(), $module->getServiceLocator());

        $events = $this->createMock(SharedEventManagerInterface::class);
        $events->expects($this->once())->method('attach')
            ->with('*', 'view.layout', [$module, 'injectImpersonationBanner']);
        $module->attachListeners($events);
    }

    public function testConfigurationDefaultsRenderingAndRoleValidation(): void
    {
        $settings = new Settings();
        $services = new ServiceManager(['services' => ['Omeka\Settings' => $settings]]);
        $module = new Module();
        $module->setServiceLocator($services);

        $module->install($services);
        $this->assertSame('global_admin', $settings->get('impersonate_min_role'));

        $settings->set('impersonate_min_role', 'editor');
        $module->install($services);
        $this->assertSame('editor', $settings->get('impersonate_min_role'), 'install must not overwrite a value');

        $html = $module->getConfigForm(new PhpRenderer());
        $this->assertStringContainsString('value="editor" selected', $html);
        $this->assertStringContainsString('value="researcher"', $html);

        $controller = new class extends \Laminas\Mvc\Controller\AbstractController {
        };
        $controller->request = new Request();
        foreach ([
            ['author' => 'author'],
            ['researcher' => 'researcher'],
            ['invalid' => 'global_admin'],
            ['' => 'global_admin'],
        ] as $post) {
            $controller->request->post = ['impersonate' => ['min_role' => array_key_first($post)]];
            $module->handleConfigForm($controller);
            $this->assertSame(reset($post), $settings->get('impersonate_min_role'));
        }

        $controller->request->post = [];
        $module->handleConfigForm($controller);
        $this->assertSame('global_admin', $settings->get('impersonate_min_role'));

        $settings->set('impersonate_min_role', 'editor');
        $controller->request = new \stdClass();
        $module->handleConfigForm($controller);
        $this->assertSame('editor', $settings->get('impersonate_min_role'));

        $this->assertIsArray($module->getConfig());
    }

    public function testBannerAndSwitchControlsRenderOnlyOnAdminRoutes(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($this->once())->method('getCsrfToken')
            ->with(ImpersonationService::CSRF_END)
            ->willReturn('end-csrf');
        $target = new User(2, 'target@example.org', 'editor');
        $target->setName('Target User');
        $admin = new User(1, 'admin@example.org', 'global_admin');
        $admin->setName('Admin User');
        $service->method('getImpersonatedUser')->willReturn($target);
        $service->method('getOriginalAdmin')->willReturn($admin);

        $mvcEvent = $this->event($service);
        $services = $mvcEvent->application->getServiceManager();
        $services->setService('Application', new class ($mvcEvent) {
            private $event;
            public function __construct($event)
            {
                $this->event = $event;
            }
            public function getMvcEvent()
            {
                return $this->event;
            }
        });
        $module = new Module();
        $module->setServiceLocator($services);

        // A non-renderer target is ignored.
        $module->injectImpersonationBanner(new Event('view.layout', new \stdClass()));

        // Public routes and missing route matches receive neither controls nor banner.
        foreach (['site', null] as $route) {
            $mvcEvent->routeMatch = $route === null ? null : $this->routeMatch($route);
            $view = new PhpRenderer();
            $module->injectImpersonationBanner(new Event('view.layout', $view));
            $this->assertSame([], $view->calls, (string) $route);
        }

        $mvcEvent->routeMatch = $this->routeMatch('admin/user');
        $view = new PhpRenderer();
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $partial = null;
        $scripts = [];
        foreach ($view->calls as [$name, $args]) {
            if ($name === 'partial') {
                $partial = $args;
            }
            if ($name === 'appendScript') {
                $scripts[] = $args[0];
            }
        }

        $this->assertSame('impersonate/admin/impersonation/banner', $partial[0]);
        $this->assertSame($target, $partial[1]['impersonatedUser']);
        $this->assertSame($admin, $partial[1]['originalAdmin']);
        $this->assertSame('end-csrf', $partial[1]['endToken']);
        $this->assertStringStartsWith('<banner>Active</banner>', $view->content);
        $this->assertCount(3, $scripts, 'head, inline and move-top scripts');
        $this->assertSame($scripts[0], $scripts[1], 'the switch script goes to both head and inline');
        $this->assertStringContainsString('switch to', $scripts[0]);
        $this->assertStringContainsString('login_as', $scripts[0]);
        $this->assertStringContainsString('.impersonate-banner', $scripts[2]);
        $this->assertContains('appendStyle', array_column($view->calls, 0));
    }

    public function testUninstallIsPublicAndHasNothingToRollBack(): void
    {
        $services = new ServiceManager();
        $module = new Module();
        $module->uninstall($services);
        $this->addToAssertionCount(1);
    }

    public function testNoBannerOrSwitchControlsWithoutActiveImpersonation(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('isImpersonating')->willReturn(false);
        $service->expects($this->never())->method('getCsrfToken');
        $service->expects($this->never())->method('getImpersonatedUser');
        $service->expects($this->never())->method('getOriginalAdmin');

        $mvcEvent = $this->event($service);
        $services = $mvcEvent->application->getServiceManager();
        $services->setService('Application', new class ($mvcEvent) {
            private $event;
            public function __construct($event)
            {
                $this->event = $event;
            }
            public function getMvcEvent()
            {
                return $this->event;
            }
        });
        $module = new Module();
        $module->setServiceLocator($services);
        $view = new PhpRenderer();
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $names = array_column($view->calls, 0);
        $this->assertContains('appendScript', $names);
        $this->assertNotContains('partial', $names);
        $this->assertSame('Content', $view->content);
    }

    public function testActiveImpersonationRendersReturnControlsWithoutManagePermission(): void
    {
        $target = new User(2, 'target@example.org', 'editor');
        $admin = new User(1, 'admin@example.org', 'global_admin');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(false);
        $service->method('isImpersonating')->willReturn(true);
        $service->expects($this->once())->method('getCsrfToken')
            ->with(ImpersonationService::CSRF_END)
            ->willReturn('end-csrf');
        $service->method('getImpersonatedUser')->willReturn($target);
        $service->method('getOriginalAdmin')->willReturn($admin);

        $mvcEvent = $this->event($service);
        $services = $mvcEvent->application->getServiceManager();
        $services->setService('Application', new class ($mvcEvent) {
            private $event;
            public function __construct($event)
            {
                $this->event = $event;
            }
            public function getMvcEvent()
            {
                return $this->event;
            }
        });
        $module = new Module();
        $module->setServiceLocator($services);
        $view = new PhpRenderer();
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $partial = null;
        foreach ($view->calls as [$name, $args]) {
            if ($name === 'partial') {
                $partial = $args;
            }
        }
        $this->assertNotNull($partial);
        $this->assertSame('end-csrf', $partial[1]['endToken']);
        $this->assertNotContains('appendStyle', array_column($view->calls, 0));
        $this->assertStringStartsWith('<banner>Active</banner>', $view->content);
    }
}
