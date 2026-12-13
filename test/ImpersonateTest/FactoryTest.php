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
    public function testServiceFactoryGivesTheServiceOmekasAclForCustomRoles(): void
    {
        $manager = new SessionManager();
        Container::setDefaultManager($manager);
        try {
            $acl = new \Omeka\Permissions\Acl();
            $acl->addRole('site_editor');
            $storage = new InMemoryStorage();
            $storage->write(new \Omeka\Entity\User(1, 'admin@example.com', 'global_admin'));
            $services = new ServiceManager(['services' => [
                'Omeka\AuthenticationService' => new AuthenticationService(null, $storage),
                'Omeka\EntityManager' => $this->createMock(EntityManagerInterface::class),
                'Omeka\Settings' => new Settings(),
                'Omeka\Connection' => new \Doctrine\DBAL\Connection(),
                'Omeka\Acl' => $acl,
            ]]);

            $service = (new ImpersonationServiceFactory())($services, ImpersonationService::class);

            $this->assertTrue($service->canImpersonate(
                new \Omeka\Entity\User(2, 'site.editor@example.com', 'site_editor')
            ));
        } finally {
            Container::setDefaultManager(null);
        }
    }

    public function testServiceFactoryUsesOmekasDefaultSessionManager(): void
    {
        $manager = new SessionManager();
        Container::setDefaultManager($manager);
        try {
            $services = new ServiceManager(['services' => [
                'Omeka\AuthenticationService' => new AuthenticationService(null, new InMemoryStorage()),
                'Omeka\EntityManager' => $this->createMock(EntityManagerInterface::class),
                'Omeka\Settings' => new Settings(),
                'Omeka\Connection' => new \Doctrine\DBAL\Connection(),
                'Omeka\Acl' => new \Omeka\Permissions\Acl(),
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
                'Omeka\Connection' => new \Doctrine\DBAL\Connection(),
                'Omeka\Acl' => new \Omeka\Permissions\Acl(),
                SessionManager::class => new SessionManager(),
            ],
            'factories' => [
                'Omeka\PsrLogger' => function () {
                    throw new \RuntimeException('Cannot open mysql://omeka:s3cr3t@db/omeka for /var/secret/app.log');
                },
            ],
        ]);

        $logFile = tempnam(sys_get_temp_dir(), 'impersonate-error-log');
        $errorLog = ini_set('error_log', $logFile);
        try {
            $service = (new ImpersonationServiceFactory())($services, ImpersonationService::class);
            $logged = (string) file_get_contents($logFile);
        } finally {
            ini_set('error_log', (string) $errorLog);
            unlink($logFile);
        }
        $this->assertInstanceOf(ImpersonationService::class, $service);
        $this->assertFalse($service->currentUserCanManage());

        foreach (['s3cr3t', 'mysql://', '/var/secret'] as $secret) {
            $this->assertStringNotContainsString($secret, $logged, 'the exception message is never logged');
        }
        $this->assertStringContainsString(
            'Impersonate: the audit logger Omeka\PsrLogger could not be created ('
            . \Laminas\ServiceManager\Exception\ServiceNotCreatedException::class . ')',
            $logged
        );
    }
}
