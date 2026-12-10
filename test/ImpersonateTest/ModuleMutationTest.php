<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Module;
use Impersonate\Service\ImpersonationService;
use Laminas\EventManager\Event;
use Laminas\Http\PhpEnvironment\Request;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceManager;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Entity\User;
use Omeka\Settings\Settings;
use PHPUnit\Framework\TestCase;

/**
 * Tests for the security-relevant Module.php branches that survived mutation
 * testing: id validation, the GET end shortcut, proxy address parsing, listener
 * wiring and the configuration form.
 */
final class ModuleMutationTest extends TestCase
{
    private function event(
        ImpersonationService $service,
        ?User $target = null,
        string $route = 'admin/user',
        array $query = ['login_as' => '2'],
        string $path = '/admin/user',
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
        $event->routeMatch = new class ($route) {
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
    }

    public function testEndShortcutMatchesOnlyTheExactPathAndOnlyGets(): void
    {
        foreach ([
            ['/admin/impersonate/end', 'GET', true],
            ['/admin/impersonate/end/', 'GET', true],
            ['/admin/impersonate/end/extra', 'GET', false],
            ['/admin/impersonate/end', 'POST', false],
        ] as [$path, $method, $expected]) {
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isImpersonating')->willReturn(true);
            $service->expects($expected ? $this->once() : $this->never())
                ->method('endImpersonation');
            $event = $this->event($service, null, 'admin', [], $path, $method);
            (new Module())->handleLoginAsParam($event);
            if ($expected) {
                $this->assertSame(302, $event->response->status);
            }
        }
    }

    public function testEndShortcutDoesNotContinueIntoTheLoginAsFlow(): void
    {
        $target = new User(2, 'target@example.org', 'author');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isImpersonating')->willReturn(true);
        $service->method('canImpersonate')->willReturn(true);
        $service->expects($this->once())->method('endImpersonation');
        $service->expects($this->never())->method('startImpersonation');

        $event = $this->event($service, $target, 'admin', ['login_as' => '2'], '/admin/impersonate/end');
        (new Module())->handleLoginAsParam($event);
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

    public function testBootstrapRegistersModuleCallbacksAtPriority100(): void
    {
        $event = $this->event($this->createMock(ImpersonationService::class));
        $event->application->getServiceManager()->setService('Omeka\Acl', new class {
            public function hasResource($resource)
            {
                return true;
            }
        });
        $module = new Module();
        $module->onBootstrap($event);

        $calls = $event->application->calls;
        $this->assertCount(2, $calls);
        $this->assertSame('route', $calls[0][0]);
        $this->assertSame('dispatch', $calls[1][0]);
        foreach ($calls as $call) {
            $this->assertSame([$module, 'handleLoginAsParam'], $call[1]);
            $this->assertSame(100, $call[2]);
        }

        // parent::onBootstrap() installs the service locator used below.
        $module->handleLoginAsParam($event);
    }

    public function testLayoutListenerUsesTheModuleCallback(): void
    {
        $module = new Module();
        $events = $this->createMock(\Laminas\EventManager\SharedEventManagerInterface::class);
        $captured = null;
        $events->expects($this->once())->method('attach')
            ->willReturnCallback(function ($target, $name, $callback) use (&$captured) {
                $captured = $callback;
            });
        $module->attachListeners($events);
        $this->assertSame([$module, 'injectImpersonationBanner'], $captured);
    }

    public function testConfigurationFormOffersAndAcceptsResearcher(): void
    {
        $settings = new Settings();
        $services = new ServiceManager(['services' => ['Omeka\Settings' => $settings]]);
        $module = new Module();
        $module->setServiceLocator($services);
        $module->install($services);

        $html = $module->getConfigForm(new PhpRenderer());
        $this->assertStringContainsString('value="researcher"', $html);

        $controller = new class extends \Laminas\Mvc\Controller\AbstractController {
        };
        $controller->request = new Request();
        $controller->request->post = ['impersonate' => ['min_role' => 'researcher']];
        $module->handleConfigForm($controller);
        $this->assertSame('researcher', $settings->get('impersonate_min_role'));

        $controller->request->post = ['impersonate' => ['min_role' => 'not-a-role']];
        $module->handleConfigForm($controller);
        $this->assertSame('global_admin', $settings->get('impersonate_min_role'));
    }

    public function testBannerScriptsCarrySessionDataAndSwitchControls(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('currentUserCanManage')->willReturn(true);
        $service->method('isImpersonating')->willReturn(true);
        $service->method('getCsrfToken')->willReturn('end-csrf');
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

        $this->assertNotNull($partial);
        $this->assertSame('impersonate/admin/impersonation/banner', $partial[0]);
        $this->assertSame($target, $partial[1]['impersonatedUser']);
        $this->assertSame($admin, $partial[1]['originalAdmin']);
        $this->assertSame('end-csrf', $partial[1]['endToken']);

        $this->assertCount(3, $scripts, 'head, inline and move-top scripts');
        $this->assertStringContainsString('switch to', $scripts[0]);
        $this->assertStringNotContainsString('%%SWITCH_TEXT%%', $scripts[0]);
        $this->assertSame($scripts[0], $scripts[1]);
        $this->assertStringContainsString('.impersonate-banner', $scripts[2]);
        $this->assertStringStartsWith('<banner>Active</banner>', $view->content);
    }
}
