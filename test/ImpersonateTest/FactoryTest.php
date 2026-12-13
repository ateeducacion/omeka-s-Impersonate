<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Controller\Factory\ImpersonationControllerFactory;
use Impersonate\Controller\ImpersonationController;
use Impersonate\Service\Factory\ImpersonationServiceFactory;
use Impersonate\Service\ImpersonationService;
use Laminas\Authentication\AuthenticationService;
use Laminas\ServiceManager\ServiceManager;
use Laminas\Session\Container;
use Laminas\Session\SessionManager;
use Omeka\Settings\Settings;
use PHPUnit\Framework\TestCase;

class FactoryTest extends TestCase
{
    public function testServiceFactoryUsesOmekasDefaultSessionManager(): void
    {
        $manager = new SessionManager();
        Container::setDefaultManager($manager);
        try {
            $services = new ServiceManager(['services' => [
                'Omeka\AuthenticationService' => new AuthenticationService(null, new InMemoryStorage()),
                'Omeka\EntityManager' => $this->createMock(EntityManagerInterface::class),
                'Omeka\Settings' => new Settings(),
                // Never consulted: Omeka does not register a session manager service.
                SessionManager::class => new SessionManager(),
            ]]);
            $service = (new ImpersonationServiceFactory())($services, ImpersonationService::class);
            $service->discardImpersonationState();
            $this->assertTrue(
                $manager->getStorage()->offsetExists(ImpersonationService::SESSION_NAMESPACE),
                'state is kept in the default manager'
            );
            $this->assertFalse($service->currentUserCanManage());

            $services->setService(ImpersonationService::class, $service);
            $controller = (new ImpersonationControllerFactory())($services, ImpersonationController::class);
            $this->assertInstanceOf(ImpersonationController::class, $controller);
        } finally {
            Container::setDefaultManager(null);
        }
    }

    public function testServiceStillBuildsWhenTheLoggerCannotBeCreated(): void
    {
        $services = new ServiceManager([
            'services' => [
                'Omeka\AuthenticationService' => new AuthenticationService(null, new InMemoryStorage()),
                'Omeka\EntityManager' => $this->createMock(EntityManagerInterface::class),
                'Omeka\Settings' => new Settings(),
                SessionManager::class => new SessionManager(),
            ],
            'factories' => [
                'Omeka\PsrLogger' => function () {
                    throw new \RuntimeException('log path not writable');
                },
            ],
        ]);

        $errorLog = ini_set('error_log', '/dev/null');
        try {
            $service = (new ImpersonationServiceFactory())($services, ImpersonationService::class);
        } finally {
            ini_set('error_log', (string) $errorLog);
        }
        $this->assertInstanceOf(ImpersonationService::class, $service);
        $this->assertFalse($service->currentUserCanManage());
    }
}
