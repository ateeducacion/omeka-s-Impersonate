<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Controller\ImpersonationController;
use Impersonate\Http\ClientIpAddress;
use Impersonate\Service\ImpersonationService;
use Laminas\Http\PhpEnvironment\Request;
use Laminas\Http\Response;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;
use PHPUnit\Framework\TestCase;

final class ControllerTest extends TestCase
{
    private array $messages = [];

    protected function setUp(): void
    {
        $this->messages = [];
    }

    private function controller(
        ?ImpersonationService $service = null,
        ?User $target = null,
        ?EntityManagerInterface $entityManager = null,
        ?ClientIpAddress $clientIpAddress = null
    ): ImpersonationController {
        if ($entityManager === null) {
            $entityManager = $this->createMock(EntityManagerInterface::class);
            $entityManager->method('find')->willReturn($target);
        }
        $controller = new ImpersonationController(
            $entityManager,
            $service ?? $this->createMock(ImpersonationService::class),
            $clientIpAddress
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
                public $route;
                public $params;
                public function toRoute($route, $params = [])
                {
                    $this->route = $route;
                    $this->params = $params;
                    return $route;
                }
            },
        ];
        return $controller;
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
            'OPTIONS' => ['OPTIONS'],
        ];
    }

    /** @dataProvider nonPostMethods */
    public function testStartAndEndRejectNonPostMethods(string $method): void
    {
        foreach (['startAction', 'endAction'] as $action) {
            $service = $this->createMock(ImpersonationService::class);
            $service->expects($this->never())->method('isCsrfTokenValid');
            $service->expects($this->never())->method('startImpersonation');
            $service->expects($this->never())->method('endImpersonation');

            $controller = $this->controller($service);
            $controller->request->method = $method;
            $response = $controller->$action();

            $this->assertSame(405, $response->status, $action);
            $this->assertSame('POST', $response->headers['Allow'], $action);
            $this->assertSame([], $this->messages, $action);
        }
    }

    public function testStartRejectsInvalidTokensIdentifiersAndMissingUsers(): void
    {
        foreach ([[false, '2', 400], [true, '', 400], [true, '-1', 400], [true, 'abc', 400],
            [true, ['2'], 400], [true, null, 400], [true, '2', 404]] as [$valid, $id, $status]) {
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn($valid);
            $service->expects($this->never())->method('startImpersonation');
            $controller = $this->controller($service);
            $controller->request->post = ['csrf' => 'token', 'target_user_id' => $id];
            $response = $controller->startAction();

            $this->assertInstanceOf(Response::class, $response);
            $this->assertSame($status, $response->status);
            $this->assertSame([], $this->messages);
        }
    }

    public function testStartValidatesTheSubmittedCsrfTokenNameAndValue(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->once())->method('isCsrfTokenValid')
            ->with(ImpersonationService::CSRF_START, 'submitted-token')
            ->willReturn(false);
        $service->expects($this->once())->method('recordCsrfFailure')->with('start', 'unknown');
        $service->expects($this->never())->method('startImpersonation');

        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => 'submitted-token', 'target_user_id' => '2'];
        $response = $controller->startAction();

        $this->assertSame(400, $response->status);
        $this->assertSame('Invalid CSRF token.', $response->content);
        $this->assertSame([], $this->messages);
    }

    public function testStartRejectsANonStringCsrfToken(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->never())->method('isCsrfTokenValid');
        $service->expects($this->once())->method('recordCsrfFailure')->with('start', 'unknown');
        $service->expects($this->never())->method('startImpersonation');

        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => ['not-a-token'], 'target_user_id' => '2'];
        $response = $controller->startAction();

        $this->assertSame(400, $response->status);
        $this->assertSame([], $this->messages);
    }

    public function testEndValidatesTheSubmittedCsrfTokenNameAndValue(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->once())->method('isCsrfTokenValid')
            ->with(ImpersonationService::CSRF_END, 'submitted-token')
            ->willReturn(false);
        $service->expects($this->once())->method('recordCsrfFailure')->with('end', 'unknown');
        $service->expects($this->never())->method('endImpersonation');

        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => 'submitted-token'];
        $response = $controller->endAction();

        $this->assertSame(400, $response->status);
        $this->assertSame('Invalid CSRF token.', $response->content);
        $this->assertSame([], $this->messages);
    }

    public function testStartRejectsNonArrayPostParameters(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->expects($this->never())->method('isCsrfTokenValid');
        $service->expects($this->once())->method('recordCsrfFailure')->with('start', 'unknown');
        $service->expects($this->never())->method('startImpersonation');

        $controller = $this->controller($service);
        $controller->request->post = 'not-an-array';
        $response = $controller->startAction();

        $this->assertSame(400, $response->status);
        $this->assertSame([], $this->messages);
    }

    public function testSuccessfulStartUsesTheExactTargetAndRedirectsToAdmin(): void
    {
        $target = new User(2, 'editor@example.org', 'editor');
        $target->setName('Editor User');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')
            ->with($this->identicalTo($target), 'unknown');

        $controller = $this->controller($service, $target);
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];

        $this->assertSame('admin', $controller->startAction());
        $this->assertSame([['success', 'You are now impersonating Editor User.']], $this->messages);
    }

    public function testStartFallsBackToEmailForTheSuccessMessage(): void
    {
        $target = new User(2, 'editor@example.org', 'editor');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);

        $controller = $this->controller($service, $target);
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->startAction();

        $this->assertSame([['success', 'You are now impersonating editor@example.org.']], $this->messages);
    }

    public function testStartMapsPermissionAndSessionFailuresToHttpStatus(): void
    {
        foreach ([
            [new PermissionDeniedException('Denied'), 403],
            [new \RuntimeException('Active'), 409],
        ] as [$exception, $status]) {
            $this->messages = [];
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn(true);
            $service->method('startImpersonation')->willThrowException($exception);
            $controller = $this->controller($service, new User(2, 'a@example.org', 'author'));
            $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];

            $response = $controller->startAction();
            $this->assertSame($status, $response->status);
            $this->assertSame($exception->getMessage(), $response->content);
            $this->assertSame([['error', $exception->getMessage()]], $this->messages);
        }
    }

    public function testStartFallsBackForAnEmptyPermissionDeniedMessage(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->method('startImpersonation')->willThrowException(new PermissionDeniedException(''));
        $controller = $this->controller($service, new User(2, 'a@example.org', 'author'));
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];

        $response = $controller->startAction();
        $this->assertSame(403, $response->status);
        $this->assertSame('You are not allowed to impersonate this user.', $response->content);
        $this->assertSame([['error', 'You are not allowed to impersonate this user.']], $this->messages);
    }

    public function testEndMapsFailuresToHttpStatus(): void
    {
        foreach ([
            [new PermissionDeniedException('Denied'), 403, 'Denied'],
            [new \RuntimeException('Gone'), 500, 'Gone'],
            [new PermissionDeniedException(''), 403, 'No impersonation session is active.'],
        ] as [$exception, $status, $message]) {
            $this->messages = [];
            $service = $this->createMock(ImpersonationService::class);
            $service->method('isCsrfTokenValid')->willReturn(true);
            $service->method('endImpersonation')->willThrowException($exception);
            $controller = $this->controller($service);
            $controller->request->post = ['csrf' => 'token'];

            $response = $controller->endAction();
            $this->assertSame($status, $response->status);
            $this->assertSame($message, $response->content);
            $this->assertSame([['error', $message]], $this->messages);
        }
    }

    public function testSuccessfulEndRestoresSessionAndRedirectsToUserBrowse(): void
    {
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('endImpersonation')->with('unknown');
        $controller = $this->controller($service);
        $controller->request->post = ['csrf' => 'token'];

        $this->assertSame('admin/default', $controller->endAction());
        $this->assertSame(['controller' => 'user', 'action' => 'browse'], $controller->plugins['redirect']->params);
        $this->assertSame(
            [['success', 'Impersonation ended. You have been restored as administrator.']],
            $this->messages
        );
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

        $controller = $this->controller($service, null, $entityManager);
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];

        $this->assertSame('admin', $controller->startAction());
    }

    public function testStartAcceptsTheLowestPositiveIdentifier(): void
    {
        $target = new User(1, 'admin@example.org', 'global_admin');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')
            ->with($this->identicalTo($target));

        $controller = $this->controller($service, $target);
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '1'];

        $this->assertSame('admin', $controller->startAction());
    }

    /** @return array<string, array{array<string, string>, string[], string}> */
    public static function clientAddresses(): array
    {
        return [
            'forwarded header ignored from an untrusted peer' => [
                ['HTTP_X_FORWARDED_FOR' => '203.0.113.5', 'REMOTE_ADDR' => '192.0.2.1'],
                [],
                '192.0.2.1',
            ],
            'trusted proxy uses the right-most untrusted hop' => [
                ['HTTP_X_FORWARDED_FOR' => '203.0.113.5, 198.51.100.7', 'REMOTE_ADDR' => '192.0.2.1'],
                ['192.0.2.1'],
                '198.51.100.7',
            ],
            'trusted proxy chain skips trusted hops' => [
                ['HTTP_X_FORWARDED_FOR' => '203.0.113.5, 10.0.0.2', 'REMOTE_ADDR' => '10.0.0.1'],
                ['10.0.0.0/8'],
                '203.0.113.5',
            ],
            'single forwarded address' => [
                ['HTTP_X_FORWARDED_FOR' => '192.0.2.9', 'REMOTE_ADDR' => '10.0.0.1'],
                ['10.0.0.1'],
                '192.0.2.9',
            ],
            'remote address fallback' => [
                ['REMOTE_ADDR' => '10.0.0.1'],
                [],
                '10.0.0.1',
            ],
            'unknown address' => [[], [], 'unknown'],
            'malformed forwarded chain falls back' => [
                ['HTTP_X_FORWARDED_FOR' => '203.0.113.5, not-an-ip', 'REMOTE_ADDR' => '192.0.2.1'],
                ['192.0.2.1'],
                '192.0.2.1',
            ],
            'IPv6 client through an IPv6 trusted proxy' => [
                ['HTTP_X_FORWARDED_FOR' => '2001:db8::1', 'REMOTE_ADDR' => '2001:db8:ffff::1'],
                ['2001:db8:ffff::/48'],
                '2001:db8::1',
            ],
        ];
    }

    /** @dataProvider clientAddresses */
    public function testStartPassesTheResolvedClientAddress(
        array $server,
        array $trustedProxies,
        string $expected
    ): void {
        $target = new User(2, 'editor@example.org', 'editor');
        $service = $this->createMock(ImpersonationService::class);
        $service->method('isCsrfTokenValid')->willReturn(true);
        $service->expects($this->once())->method('startImpersonation')
            ->with($this->identicalTo($target), $expected);

        $controller = $this->controller(
            $service,
            $target,
            null,
            new ClientIpAddress($trustedProxies)
        );
        $controller->request->post = ['csrf' => 'token', 'target_user_id' => '2'];
        $controller->request->server = $server;

        $this->assertSame('admin', $controller->startAction());
    }
}
