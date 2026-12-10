<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Controller\ImpersonationController;
use Impersonate\Service\ImpersonationService;
use Laminas\Http\PhpEnvironment\Request;
use Laminas\Http\Response;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;
use PHPUnit\Framework\TestCase;

/**
 * Tests for the controller branches that survived mutation testing: id
 * sanitizing, proxy address parsing, messenger feedback and message fallbacks.
 */
final class ControllerMutationTest extends TestCase
{
    private array $messages = [];

    private function controller(?ImpersonationService $service = null, ?User $target = null): ImpersonationController
    {
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->method('find')->willReturn($target);
        $controller = new ImpersonationController(
            $entityManager,
            $service ?? $this->createMock(ImpersonationService::class)
        );
        $controller->request = new Request();
        $controller->request->method = 'POST';
        $controller->response = new Response();
        $controller->plugins = [
            'translate' => static function ($text) {
                return $text;
            },
            'params' => new class ($controller->request) {
                private $request;
                public function __construct($request)
                {
                    $this->request = $request;
                }
                public function fromPost($key = null)
                {
                    return $key === null ? $this->request->post : ($this->request->post[$key] ?? null);
                }
            },
            'messenger' => new class ($this->messages) {
                private array $messages;
                public function __construct(array &$messages)
                {
                    $this->messages = &$messages;
                }
                public function addError($text): void
                {
                    $this->messages[] = ['error', $text];
                }
                public function addSuccess($text): void
                {
                    $this->messages[] = ['success', $text];
                }
            },
            'redirect' => new class {
                public function toRoute($route)
                {
                    return $route;
                }
            },
        ];
        return $controller;
    }

    public function testStartRejectsNonPositiveIdentifiers(): void
    {
        foreach (['0', '-1'] as $id) {
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn(true);
            $service->expects($this->never())->method('startImpersonation');
            $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
            $controller->request->post = ['csrf' => 'token', 'target_user_id' => $id];
            $this->assertSame(400, $controller->startAction()->status);
        }
    }

    public function testStartPassesAnIntegerIdentifierToTheEntityManager(): void
    {
        $target = new User(2, 'editor@example.org', 'editor');
        $entityManager = $this->createMock(EntityManagerInterface::class);
        $entityManager->expects($this->once())->method('find')
            ->with(User::class, $this->identicalTo(2))
            ->willReturn($target);
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $controller = new ImpersonationController($entityManager, $service);
        $controller->request = new Request();
        $controller->request->method = 'POST';
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->response = new Response();
        $controller->plugins = [
            'translate' => static function ($text) {
                return $text;
            },
            'params' => new class ($controller->request) {
                private $request;
                public function __construct($request)
                {
                    $this->request = $request;
                }
                public function fromPost($key = null)
                {
                    return $key === null ? $this->request->post : ($this->request->post[$key] ?? null);
                }
            },
            'messenger' => new class {
                public function addError($text): void
                {
                }
                public function addSuccess($text): void
                {
                }
            },
            'redirect' => new class {
                public function toRoute($route)
                {
                    return $route;
                }
            },
        ];

        $this->assertSame('admin', $controller->startAction());
    }

    public function testStartFallsBackToEmailForTheSuccessMessage(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $target = new User(2, 'editor@example.org', 'editor');
        $controller = $this->controller($service, $target);
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->startAction();

        $this->assertSame([['success', 'You are now impersonating editor@example.org.']], $this->messages);
    }

    public function testMessengerReceivesErrorsAndSuccesses(): void
    {
        $failures = [
            [new PermissionDeniedException('Denied'), 'error', 'Denied'],
            [new \RuntimeException('Active'), 'error', 'Active'],
        ];
        foreach ($failures as [$exception, $kind, $text]) {
            $this->messages = [];
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn(true);
            $service->method('startImpersonation')->willThrowException($exception);
            $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
            $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
            $controller->startAction();
            $this->assertSame([[$kind, $text]], $this->messages);
        }

        $this->messages = [];
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->startAction();
        $this->assertSame('success', $this->messages[0][0]);

        foreach ([new PermissionDeniedException('Denied'), new \RuntimeException('Gone')] as $exception) {
            $this->messages = [];
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn(true);
            $service->method('endImpersonation')->willThrowException($exception);
            $controller = $this->controller($service);
            $controller->request->post = ['csrf' => 'token'];
            $controller->endAction();
            $this->assertSame([['error', $exception->getMessage()]], $this->messages);
        }

        $this->messages = [];
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => 'token'];
        $controller->endAction();
        $this->assertSame(
            [['success', 'Impersonation ended. You have been restored as administrator.']],
            $this->messages
        );
    }

    public function testEndUsesFallbackWhenTheExceptionMessageIsEmpty(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->method('endImpersonation')->willThrowException(new PermissionDeniedException(''));
        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => 'token'];

        $response = $controller->endAction();
        $this->assertSame(403, $response->status);
        $this->assertSame('No impersonation session is active.', $response->content);
        $this->assertSame([['error', 'No impersonation session is active.']], $this->messages);
    }

    public function testStartAcceptsTheFirstValidIdentifier(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation');
        $controller = $this->controller($service, new User(1, 'admin@example.org', 'global_admin'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '1'];
        $this->assertSame('admin', $controller->startAction());
    }

    public function testRemoteAddressIsUsedWithoutForwardedHeader(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with(
            $this->isInstanceOf(User::class),
            '10.0.0.1'
        );
        $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->request->server = ['REMOTE_ADDR' => '10.0.0.1'];
        $controller->startAction();
    }

    public function testForwardedAddressIsTrimmedAndWinsOverRemoteAddr(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with(
            $this->isInstanceOf(User::class),
            '192.0.2.9'
        );
        $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->request->server = [
            'HTTP_X_FORWARDED_FOR' => ' 192.0.2.9 , 192.0.2.10',
            'REMOTE_ADDR' => '10.0.0.1',
        ];
        $controller->startAction();
    }

    public function testSingleForwardedAddressDoesNotFallBackToRemoteAddr(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')->with(
            $this->isInstanceOf(User::class),
            '192.0.2.9'
        );
        $controller = $this->controller($service, new User(2, 'editor@example.org', 'editor'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->request->server = [
            'HTTP_X_FORWARDED_FOR' => '192.0.2.9',
            'REMOTE_ADDR' => '10.0.0.1',
        ];
        $controller->startAction();
    }
}
