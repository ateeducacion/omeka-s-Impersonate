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

    /** Doctrine's entity manager: event listeners and the scheduled entity updates of a flush. */
    private function doctrine(array $updates = [])
    {
        return new class ($updates) {
            public array $listeners = [];
            private array $updates;
            public function __construct(array $updates)
            {
                $this->updates = $updates;
            }
            public function getEventManager()
            {
                return $this;
            }
            public function addEventListener($event, $listener): void
            {
                $this->listeners[] = [$event, $listener];
            }
            public function getUnitOfWork()
            {
                return $this;
            }
            public function getScheduledEntityUpdates(): array
            {
                return $this->updates;
            }
        };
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
            'Omeka\EntityManager' => $this->doctrine(),
        ]]);
        $event = $this->mvcEvent($services);

        $module = new Module();
        $module->onBootstrap($event);

        $this->assertSame($services, $module->getServiceLocator());
        $this->assertSame(
            [['onFlush', $module]],
            $services->get('Omeka\EntityManager')->listeners,
            'deactivating the module is detected when Omeka flushes its entity'
        );
        $this->assertSame(
            [[MvcEvent::EVENT_DISPATCH, [$module, 'revalidateImpersonation'], 2000]],
            $event->application->calls,
            'only the pre-dispatch revalidation listener; the GET shortcut listeners are gone'
        );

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
            'Omeka\EntityManager' => $this->doctrine(),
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
            'Omeka\EntityManager' => $this->doctrine(),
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
        $events->expects($this->exactly(5))->method('attach')
            ->willReturnCallback(function (...$args) use (&$calls) {
                $calls[] = array_slice($args, 0, 3);
            });
        $module->attachListeners($events);
        $this->assertSame([
            ['*', 'view.layout', [$module, 'injectImpersonationBanner']],
            ['Omeka\\Controller\\Admin\\User', 'view.browse.actions', [$module, 'renderSwitchAction']],
            ['Omeka\\Controller\\Admin\\User', 'view.browse.after', [$module, 'renderSwitchForm']],
            ['Omeka\\Controller\\LoginController', 'user.login', [$module, 'discardImpersonationOnLogin']],
            ['Omeka\\Controller\\LoginController', 'user.logout', [$module, 'revokeImpersonationOnLogout']],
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

    public function testUninstallRevokesEveryImpersonationGrant(): void
    {
        $connection = new \Doctrine\DBAL\Connection();
        (new Module())->uninstall(new ServiceManager(['services' => ['Omeka\Connection' => $connection]]));

        $this->assertSame(
            [['DELETE FROM user_setting WHERE id = ?', ['impersonate_active_session']]],
            $connection->statements,
            'only the module\'s own setting'
        );
    }

    /** @return array<string, array{array<object>, bool}> */
    public static function flushedModules(): array
    {
        return [
            'this module deactivated' => [[new \Omeka\Entity\Module('Impersonate', false)], true],
            'this module still active (e.g. upgraded)' => [[new \Omeka\Entity\Module('Impersonate', true)], false],
            'another module deactivated' => [[new \Omeka\Entity\Module('Mapping', false)], false],
            'other entities' => [[new User()], false],
        ];
    }

    /** @dataProvider flushedModules */
    public function testDeactivationRevokesEveryImpersonationGrant(array $updates, bool $revoked): void
    {
        $connection = new \Doctrine\DBAL\Connection();
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            'Omeka\Connection' => $connection,
            'Omeka\EntityManager' => $this->doctrine($updates),
        ]]));

        $module->onFlush();

        $this->assertSame(
            $revoked ? [['DELETE FROM user_setting WHERE id = ?', ['impersonate_active_session']]] : [],
            $connection->statements
        );
    }

    public function testLogoutRevokesTheImpersonationGrantOfTheSession(): void
    {
        $impersonation = $this->createMock(ImpersonationService::class);
        $impersonation->expects($this->once())->method('revokeOnLogout')->with('192.0.2.7');
        $request = new Request();
        $request->server = ['REMOTE_ADDR' => '192.0.2.7'];
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            ImpersonationService::class => $impersonation,
            'Omeka\Settings' => new Settings(),
            'Application' => new class ($request) {
                private $request;
                public function __construct($request)
                {
                    $this->request = $request;
                }
                public function getRequest()
                {
                    return $this->request;
                }
            },
        ]]));

        $module->revokeImpersonationOnLogout();
    }

    public function testLayoutNeverInjectsClientSideSwitchControls(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('isImpersonating')->willReturn(false);
        $service->expects($this->never())->method('getCsrfToken');
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            ImpersonationService::class => $service,
        ]]));

        $view = new PhpRenderer();
        $module->injectImpersonationBanner(new Event('view.layout', $view));

        $this->assertSame([], $view->calls, 'no DOM-scraping script, no start token in the page');
    }

    private function userRow(int $id)
    {
        return new class ($id) {
            private $id;
            public function __construct($id)
            {
                $this->id = $id;
            }
            public function id()
            {
                return $this->id;
            }
        };
    }

    public function testSwitchActionIsServerRenderedOnlyForUsersTheServiceAllows(): void
    {
        $allowed = new User(2, 'editor@example.org', 'editor');
        $denied = new User(3, 'admin@example.org', 'global_admin');
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->method('find')->willReturnCallback(function ($class, $id) use ($allowed, $denied) {
            return [2 => $allowed, 3 => $denied][$id] ?? null;
        });
        $service = $this->createMock(ImpersonationService::class);
        $service->method('canImpersonate')->willReturnCallback(function (User $user) use ($allowed) {
            return $user === $allowed;
        });
        $service->method('getCsrfToken')->with(ImpersonationService::CSRF_START)->willReturn('start-csrf');
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            ImpersonationService::class => $service,
            'Omeka\EntityManager' => $entityManager,
        ]]));
        $view = new PhpRenderer();

        ob_start();
        foreach ([2, 3, 404, 2] as $id) {
            $module->renderSwitchAction(new Event('view.browse.actions', $view, ['resource' => $this->userRow($id)]));
        }
        $module->renderSwitchAction(new Event('view.browse.actions', $view, ['resource' => null]));
        $module->renderSwitchAction(new Event('view.browse.actions', new \stdClass(), [
            'resource' => $this->userRow(2),
        ]));
        $module->renderSwitchForm(new Event('view.browse.after', $view));
        $output = ob_get_clean();

        $partials = array_values(array_filter($view->calls, function ($call) {
            return $call[0] === 'partial';
        }));
        $this->assertCount(3, $partials, 'only the allowed user, once per row, then the form');
        foreach (array_slice($partials, 0, 2) as [, $args]) {
            $this->assertSame('impersonate/admin/impersonation/switch-action', $args[0]);
            $this->assertSame(['targetId' => 2], $args[1]);
        }
        // The form follows the batch form: a form nested in it would be dropped
        // by the HTML parser, and the first row's button would submit the batch form.
        $this->assertSame(
            ['impersonate/admin/impersonation/switch-form', ['csrfToken' => 'start-csrf']],
            $partials[2][1]
        );
        $this->assertSame(str_repeat('<banner>Active</banner>', 3), $output);
        $this->assertCount(
            1,
            array_filter(array_column($view->calls, 0), function ($name) {
                return $name === 'appendStyle';
            }),
            'the control style is added once per page'
        );
    }

    public function testSwitchFormIsRenderedOnlyAfterASwitchControl(): void
    {
        $module = new Module();
        $module->setServiceLocator(new ServiceManager(['services' => [
            ImpersonationService::class => $this->createMock(ImpersonationService::class),
        ]]));
        $view = new PhpRenderer();

        $module->renderSwitchForm(new Event('view.browse.after', $view));

        $this->assertSame([], $view->calls);
    }

    public function testSwitchActionTemplatePostsAnEscapedFormWithAnAccessibleLabel(): void
    {
        $view = new class {
            public function translate($text)
            {
                return $text . ' "<x>"';
            }
            public function url($route)
            {
                return '/impersonate/start?a=1&b=2';
            }
            public function escapeHtmlAttr($value)
            {
                return htmlspecialchars((string) $value, ENT_QUOTES);
            }
        };
        $render = \Closure::bind(function (string $template, array $variables) {
            extract($variables);
            ob_start();
            include dirname(__DIR__, 2) . "/view/impersonate/admin/impersonation/$template.phtml";
            return ob_get_clean();
        }, $view, get_class($view));

        $button = $render('switch-action', ['targetId' => 7]);
        $form = $render('switch-form', ['csrfToken' => 'tok"en']);

        $this->assertStringNotContainsString('<form', $button);
        $this->assertStringContainsString(
            '<button type="submit" form="impersonate-switch-form" name="target_user_id" value="7"',
            $button
        );
        $this->assertStringContainsString(
            'aria-label="Impersonate this user &quot;&lt;x&gt;&quot;"',
            $button
        );
        $this->assertStringContainsString(
            '<form method="post" action="/impersonate/start?a=1&amp;b=2" id="impersonate-switch-form"',
            $form
        );
        $this->assertStringContainsString('name="csrf" value="tok&quot;en"', $form);
        foreach ([$button, $form] as $html) {
            $this->assertStringNotContainsString('<x>', $html);
            $this->assertStringNotContainsString('<script', $html);
        }
    }

    private function dispatchEvent(array $params, ImpersonationService $service, $acl = null): MvcEvent
    {
        $settings = new Settings();
        $services = new ServiceManager(['services' => [
            ImpersonationService::class => $service,
            'Omeka\Settings' => $settings,
            'Omeka\Acl' => $acl ?? new class {
                public function userIsAllowed($resource, $privilege)
                {
                    return true;
                }
            },
        ]]);
        $event = $this->mvcEvent($services);
        $event->routeMatch = new class ($params) {
            private $params;
            public function __construct($params)
            {
                $this->params = $params;
            }
            public function getParam($name, $default = null)
            {
                return $this->params[$name] ?? $default;
            }
        };
        $request = new Request();
        $request->server = ['REMOTE_ADDR' => '192.0.2.9'];
        $event->request = $request;
        $event->response = new \Laminas\Http\Response();
        $event->router = new class {
            public function assemble($params, $options)
            {
                return '/' . $options['name'];
            }
        };
        return $event;
    }

    public function testRevalidationRedirectsAdminRequestsToLoginAfterASignOut(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->once())->method('enforceSessionInvariants')
            ->with('192.0.2.9')->willReturn(true);
        $service->expects($this->never())->method('recordAccessDenied');
        $event = $this->dispatchEvent(['__ADMIN__' => true, 'controller' => 'Omeka\Controller\Admin\Index'], $service);
        $module = new Module();
        $module->setServiceLocator($event->getApplication()->getServiceManager());

        $response = $module->revalidateImpersonation($event);

        $this->assertSame($event->getResponse(), $response);
        $this->assertSame(302, $response->status);
        $this->assertSame(['Location' => '/login'], $response->headers);
    }

    public function testRevalidationLetsPublicRequestsContinueAsAnonymousAfterASignOut(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('enforceSessionInvariants')->willReturn(true);
        $event = $this->dispatchEvent(['controller' => 'Omeka\Controller\Site\Page'], $service);
        $module = new Module();
        $module->setServiceLocator($event->getApplication()->getServiceManager());

        $this->assertNull($module->revalidateImpersonation($event), 'no redirect, so no loop');
        $this->assertSame(200, $event->getResponse()->status);
    }

    /** @dataProvider requestKinds */
    public function testRevalidationNeverLetsARequestContinueWhenTheCleanupFails(array $params): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('enforceSessionInvariants')
            ->willThrowException(new \RuntimeException('The session could not be invalidated and was destroyed.'));
        $event = $this->dispatchEvent($params, $service);
        $module = new Module();
        $module->setServiceLocator($event->getApplication()->getServiceManager());

        $response = $module->revalidateImpersonation($event);

        $this->assertSame($event->getResponse(), $response, 'returning the response short-circuits the dispatch');
        $this->assertSame(500, $response->status);
        $this->assertSame('The session could not be secured. Please sign in again.', $response->content);
    }

    public static function requestKinds(): array
    {
        return [
            'admin' => [['__ADMIN__' => true, 'controller' => 'Omeka\Controller\Admin\Index']],
            'public' => [['controller' => 'Omeka\Controller\Site\Page']],
        ];
    }

    public function testRevalidationSkipsKeyAuthenticatedApiRequests(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->never())->method('enforceSessionInvariants');
        $event = $this->dispatchEvent(['__KEYAUTH__' => true, 'controller' => 'Omeka\Controller\Api'], $service);
        $module = new Module();
        $module->setServiceLocator($event->getApplication()->getServiceManager());

        $this->assertNull($module->revalidateImpersonation($event));

        $event->routeMatch = null;
        $this->assertNull($module->revalidateImpersonation($event));
    }

    public function testRevalidationAuditsImpersonationRequestsTheAclWillReject(): void
    {
        $acl = new class {
            public $checked = [];
            public function userIsAllowed($resource, $privilege)
            {
                $this->checked[] = [$resource, $privilege];
                return $privilege === 'end';
            }
        };
        $service = $this->createMock(ImpersonationService::class);
        $service->method('enforceSessionInvariants')->willReturn(false);
        $service->expects($this->once())->method('recordAccessDenied')->with('start', '192.0.2.9');
        $module = new Module();

        foreach (['start', 'end'] as $action) {
            $event = $this->dispatchEvent([
                '__ADMIN__' => true,
                'controller' => \Impersonate\Controller\ImpersonationController::class,
                'action' => $action,
            ], $service, $acl);
            $module->setServiceLocator($event->getApplication()->getServiceManager());
            $this->assertNull($module->revalidateImpersonation($event));
        }
        $other = $this->dispatchEvent(
            ['__ADMIN__' => true, 'controller' => 'Omeka\Controller\Admin\User'],
            $service,
            $acl
        );
        $module->setServiceLocator($other->getApplication()->getServiceManager());
        $module->revalidateImpersonation($other);

        $this->assertSame([
            [\Impersonate\Controller\ImpersonationController::class, 'start'],
            [\Impersonate\Controller\ImpersonationController::class, 'end'],
        ], $acl->checked, 'only impersonation routes are checked');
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
