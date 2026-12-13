<?php

declare(strict_types=1);

namespace Impersonate\Service\Factory;

use Impersonate\Log\ImpersonationAuditLogger;
use Impersonate\Service\ActiveImpersonationGrants;
use Impersonate\Service\ImpersonationService;
use Laminas\Session\Container;
use Laminas\ServiceManager\Factory\FactoryInterface;
use Psr\Container\ContainerInterface;

class ImpersonationServiceFactory implements FactoryInterface
{
    public function __invoke(
        ContainerInterface $container,
        $requestedName,
        ?array $options = null
    ): ImpersonationService {
        // Omeka configures its session manager (cookie options, database save
        // handler) in MvcListeners::bootstrapSession() and only registers it as
        // the default container manager, not as a service.
        $sessionManager = Container::getDefaultManager();

        // Audit logging is best-effort: a logger that cannot be built must not
        // make the impersonation service, and thus every page, unavailable.
        $logger = null;
        foreach (['Omeka\\PsrLogger', 'Omeka\\Logger'] as $name) {
            try {
                if ($container->has($name)) {
                    $logger = $container->get($name);
                    break;
                }
            } catch (\Throwable $exception) {
                // Never the exception message: it may carry configuration
                // details such as paths or credentials.
                error_log(sprintf(
                    'Impersonate: the audit logger %s could not be created (%s); audit events are not recorded.',
                    $name,
                    get_class($exception)
                ));
            }
        }

        return new ImpersonationService(
            $container->get('Omeka\\AuthenticationService'),
            $container->get('Omeka\\EntityManager'),
            $sessionManager,
            $container->get('Omeka\\Settings'),
            new ImpersonationAuditLogger($logger),
            new ActiveImpersonationGrants($container->get('Omeka\\Connection')),
            $container->get('Omeka\\Acl')
        );
    }
}
