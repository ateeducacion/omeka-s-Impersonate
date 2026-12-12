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
    private function mvcEvent(ServiceManager $services, ?string $route = 'admin/user'): MvcEvent
    {
        $event = new MvcEvent();
        $event->application = new class ($services) {
            private $services;
            public $calls = [];
            public function __construct($services)
            {
                $this->services = $services;
            }
            public function getServiceManager()
            {
                return $this->services;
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
        $event->routeMatch = $route === null ? null : new class ($route) {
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
        return $event;
    }

    private function application(ServiceManager $services, MvcEvent $event): ServiceManager
    {
        $services->setService('Application', new class ($event) {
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
        return $services;
    }

    public function testBootstrapSyncsControllerRulesAndKeepsNoRequestListeners(): void
    {
        $settings = new Settings();
        $settings->set('impersonate_min_role', 'editor');
        $acl = new class {
            public $allowed = [];
            public $denied = [];
            public function allow($role, $resource, $privilege)
            {
                $this->allowed[] = [$role, $resource, $privilege];
            }
            public function deny($role, $resource, $privilege)
            {
                $this->denied[] = [$role, $resource, $privilege];
            }
        };
        $services = new ServiceManager(['services' => [
            'Omeka\Acl' => $acl,
            'Omeka\Settings' => $settings,
        ]]);
        $event = $this->mvcEvent($services);

        $module = new Module();
        $module->onBootstrap($event);

        $this->assertSame($services, $module->getServiceLocator());
        $this->assertSame([], $event->application->calls, 'GET shortcut listeners must be gone');

        $startRoles = [];
        $endRoles = [];
        foreach ($acl->allowed as [$role, $resource, $privilege]) {
            $this->assertSame(\Impersonate\Controller\ImpersonationController::class, $resource);
            if ($privilege === 'start') {
                $startRoles[] = $role;
            } elseif ($privilege === 'end') {
                $endRoles[] = $role;
            }
        }
        foreach (['editor', 'site_admin', 'global_admin', 'super'] as $role) {
            $this->assertContains($role, $startRoles);
        }
        foreach (['researcher', 'author', 'reviewer'] as $role) {
            $this->assertNotContains($role, $startRoles);
        }
        $controller = \Impersonate\Controller\ImpersonationController::class;
        $this->assertSame(
            [
                ['researcher', $controller, 'start'],
                ['author', $controller, 'start'],
                ['reviewer', $controller, 'start'],
            ],
            $acl->denied,
            'roles below the minimum are denied explicitly, overriding blanket allows'
        );
        $this->assertSame(
            [null],
            $endRoles,
            'every authenticated role can end an impersonation'
        );
    }

    public function testBootstrapSkipsRolesNotRegisteredInTheAcl(): void
    {
        $acl = new class {
            public $allowed = [];
            public function hasRole($role)
            {
                return $role !== 'super';
            }
            public function allow($role, $resource, $privilege)
            {
                $this->allowed[] = [$role, $privilege];
            }
            public function deny($role, $resource, $privilege)
            {
            }
        };
        $settings = new Settings();
        $settings->set('impersonate_min_role', 'global_admin');
        $services = new ServiceManager(['services' => [
            'Omeka\Acl' => $acl,
            'Omeka\Settings' => $settings,
        ]]);

        (new Module())->onBootstrap($this->mvcEvent($services));

        $this->assertNotContains('super', array_column($acl->allowed, 0));
        $this->assertContains(['global_admin', 'start'], $acl->allowed);
        $this->assertContains([null, 'end'], $acl->allowed);
    }

    /** @return array<string, array{mixed}> */
    public static function invalidMinimumRoles(): array
    {
        return [
            'missing' => [null],
            'empty' => [''],
            'non-string' => [123],
            'unknown' => ['not-a-role'],
            'non-configurable' => ['super'],
        ];
    }

    /** @dataProvider invalidMinimumRoles */
    public function testBootstrapFallsBackToGlobalAdminForInvalidMinimumRole($configured): void
    {
        $settings = new Settings();
        if ($configured !== null) {
            $settings->set('impersonate_min_role', $configured);
        }
        $acl = new class {
            public $allowed = [];
            public function allow($role, $resource, $privilege)
            {
                $this->allowed[] = [$role, $privilege];
            }
            public function deny($role, $resource, $privilege)
            {
            }
        };
        $services = new ServiceManager(['services' => [
            'Omeka\Acl' => $acl,
            'Omeka\Settings' => $settings,
        ]]);
        (new Module())->onBootstrap($this->mvcEvent($services));

        $startRoles = array_column(array_filter($acl->allowed, function ($rule) {
            return $rule[1] === 'start';
        }), 0);
        $this->assertSame(['global_admin', 'super'], array_values($startRoles));
    }

    public function testLayoutListenerUsesTheModuleCallback(): void
    {
        $module = new Module();
        $events = $this->createMock(SharedEventManagerInterface::class);
        $calls = [];
        $events->expects($this->exactly(2))->method('attach')
            ->willReturnCallback(function (...$args) use (&$calls) {
                $calls[] = array_slice($args, 0, 3);
            });
        $module->attachListeners($events);
        $this->assertSame([
            ['*', 'view.layout', [$module, 'injectImpersonationBanner']],
            ['Omeka\\Controller\\LoginController', 'user.login', [$module, 'discardImpersonationOnLogin']],
        ], $calls);
    }

    public function testLoginDiscardsLeftoverImpersonationState(): void
    {
        $impersonation = $this->createMock(ImpersonationService::class);
        $impersonation->expects($this->once())->method('discardImpersonationState');
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            ImpersonationService::class => $impersonation,
        ]]));

        $module->discardImpersonationOnLogin();
    }

    public function testConfigurationDefaultsRenderingAndValidation(): void
    {
        $settings = new Settings();
        $services = new ServiceManager(['services' => ['Omeka\Settings' => $settings]]);
        $module = new Module();
        $module->setServiceLocator($services);

        $module->install($services);
        $this->assertSame('global_admin', $settings->get('impersonate_min_role'));
        $this->assertSame('', $settings->get('impersonate_trusted_proxies'));

        $settings->set('impersonate_min_role', 'editor');
        $settings->set('impersonate_trusted_proxies', '192.0.2.1');
        $module->install($services);
        $this->assertSame('editor', $settings->get('impersonate_min_role'));
        $this->assertSame('192.0.2.1', $settings->get('impersonate_trusted_proxies'));

        $html = $module->getConfigForm(new PhpRenderer());
        $this->assertStringContainsString('value="editor" selected', $html);
        $this->assertStringContainsString('value="researcher"', $html);
        $this->assertStringContainsString('value="192.0.2.1"', $html);
        $this->assertStringContainsString('name="impersonate[trusted_proxies]"', $html);

        $controller = new class extends \Laminas\Mvc\Controller\AbstractController {
        };
        $controller->request = new Request();
        foreach ([
            ['author', ''],
            ['researcher', ' 10.0.0.0/8 , 2001:db8::/32 '],
            ['invalid', 'not-an-ip'],
            ['', '192.0.2.1, not-an-ip'],
        ] as [$role, $trusted]) {
            $controller->request->post = [
                'impersonate' => ['min_role' => $role, 'trusted_proxies' => $trusted],
            ];
            $module->handleConfigForm($controller);
            $expectedRole = in_array($role, ['author', 'researcher'], true) ? $role : 'global_admin';
            $this->assertSame($expectedRole, $settings->get('impersonate_min_role'));
        }
        $this->assertSame(
            '192.0.2.1',
            $settings->get('impersonate_trusted_proxies'),
            'invalid proxy entries are dropped'
        );

        $controller->request->post = [];
        $module->handleConfigForm($controller);
        $this->assertSame('global_admin', $settings->get('impersonate_min_role'));
        $this->assertSame('', $settings->get('impersonate_trusted_proxies'));

        $settings->set('impersonate_min_role', 'editor');
        $controller->request = new \stdClass();
        $module->handleConfigForm($controller);
        $this->assertSame('editor', $settings->get('impersonate_min_role'));

        $this->assertIsArray($module->getConfig());
    }

    public function testUninstallIsPublicAndHasNothingToRollBack(): void
    {
        $module = new Module();
        $module->uninstall(new ServiceManager());
        $this->addToAssertionCount(1);
    }

    public function testSwitchControlsAreOnlyRenderedOnAdminRoutes(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('isImpersonating')->willReturn(false);
        $service->method('getCsrfToken')->willReturn('start-csrf');

        $mvcEvent = $this->mvcEvent(new ServiceManager(['services' => [
            ImpersonationService::class => $service,
        ]]));
        $module = new Module();
        $module->setServiceLocator($this->application($mvcEvent->getApplication()->getServiceManager(), $mvcEvent));

        foreach (['site', null] as $route) {
            $mvcEvent->routeMatch = $route === null ? null : $this->mvcEvent(new ServiceManager(), $route)->routeMatch;
            $view = new PhpRenderer();
            $module->injectImpersonationBanner(new Event('view.layout', $view));
            $this->assertSame([], $view->calls, (string) $route);
        }

        $mvcEvent->routeMatch = $this->mvcEvent(new ServiceManager(), 'admin/user')->routeMatch;
        $view = new PhpRenderer();
        $view->urlPrefix = '/omeka';
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $names = array_column($view->calls, 0);
        $this->assertContains('appendStyle', $names);
        $this->assertContains('appendScript', $names);
        $this->assertNotContains('partial', $names, 'no banner without an active impersonation');
        $scripts = [];
        foreach ($view->calls as [$name, $args]) {
            if ($name === 'appendScript') {
                $scripts[] = $args[0];
            }
        }
        $this->assertCount(2, $scripts, 'the switch script goes to head and inline');
        $this->assertSame($scripts[0], $scripts[1]);
        foreach ($scripts as $script) {
            $this->assertStringContainsString('impersonate-post-form', $script);
            $this->assertStringContainsString('/omeka/impersonate/start', $script);
            $this->assertStringContainsString('start-csrf', $script);
            $this->assertStringContainsString('target_user_id', $script);
            $this->assertStringNotContainsString('login_as', $script);
            $this->assertStringNotContainsString('%%', $script);
        }
    }

    public function testBannerIsRenderedOnEveryRouteWhileImpersonating(): void
    {
        $target = new User(2, 'target@example.org', 'editor');
        $target->setName('Target User');
        $admin = new User(1, 'admin@example.org', 'global_admin');
        $admin->setName('Admin User');

        foreach (['admin/user', 'site', null] as $route) {
            $service = $this->createMock(ImpersonationService::class);
            $service->method('currentUserCanManage')->willReturn(false);
            $service->method('isImpersonating')->willReturn(true);
            $service->expects($this->once())->method('getCsrfToken')
                ->with(ImpersonationService::CSRF_END)
                ->willReturn('end-csrf');
            $service->method('getImpersonatedUser')->willReturn($target);
            $service->method('getOriginalAdmin')->willReturn($admin);

            $mvcEvent = $this->mvcEvent(new ServiceManager(['services' => [
                ImpersonationService::class => $service,
            ]]), $route);
            $module = new Module();
            $module->setServiceLocator(
                $this->application($mvcEvent->getApplication()->getServiceManager(), $mvcEvent)
            );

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

            $this->assertNotNull($partial, (string) $route);
            $this->assertSame('impersonate/admin/impersonation/banner', $partial[0]);
            $this->assertSame($target, $partial[1]['impersonatedUser']);
            $this->assertSame($admin, $partial[1]['originalAdmin']);
            $this->assertSame('end-csrf', $partial[1]['endToken']);
            $this->assertStringStartsWith('<banner>Active</banner>', $view->content);
            $this->assertCount(1, $scripts, 'only the move-top script without manage permission');
            $this->assertStringContainsString('.impersonate-banner', $scripts[0]);
            $this->assertNotContains('appendStyle', array_column($view->calls, 0));
        }
    }

    public function testNoBannerOrControlsWithoutActiveImpersonation(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(false);
        $service->method('isImpersonating')->willReturn(false);
        $service->expects($this->never())->method('getCsrfToken');

        $mvcEvent = $this->mvcEvent(new ServiceManager(['services' => [
            ImpersonationService::class => $service,
        ]]));
        $module = new Module();
        $module->setServiceLocator(
            $this->application($mvcEvent->getApplication()->getServiceManager(), $mvcEvent)
        );
        $view = new PhpRenderer();
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $this->assertSame([], $view->calls);
        $this->assertSame('Content', $view->content);
    }
}
