<?php

declare(strict_types=1);

namespace Impersonate;

use Laminas\Router\Http\Literal;

return [
    'view_manager' => [
        'template_path_stack' => [
            __DIR__ . '/../view',
        ],
    ],
    'translator' => [
        'translation_file_patterns' => [
            [
                'type' => 'gettext',
                'base_dir' => dirname(__DIR__) . '/language',
                'pattern' => '%s.mo',
                'text_domain' => null,
            ],
        ],
    ],
    'service_manager' => [
        'factories' => [
            Service\ImpersonationService::class => Service\Factory\ImpersonationServiceFactory::class,
        ],
    ],
    'controllers' => [
        'factories' => [
            Controller\ImpersonationController::class => Controller\Factory\ImpersonationControllerFactory::class,
        ],
    ],
    'router' => [
        'routes' => [
            // Dedicated routes: a child of the admin route would be shadowed by
            // Omeka's generic /admin/:controller[/:action] route.
            'impersonate' => [
                'type' => Literal::class,
                'options' => [
                    'route' => '/impersonate',
                    'defaults' => [
                        '__ADMIN__' => true,
                    ],
                ],
                'may_terminate' => false,
                'child_routes' => [
                    'start' => [
                        'type' => Literal::class,
                        'options' => [
                            'route' => '/start',
                            'defaults' => [
                                'controller' => Controller\ImpersonationController::class,
                                'action' => 'start',
                            ],
                        ],
                    ],
                    'end' => [
                        'type' => Literal::class,
                        'options' => [
                            'route' => '/end',
                            'defaults' => [
                                'controller' => Controller\ImpersonationController::class,
                                'action' => 'end',
                            ],
                        ],
                    ],
                ],
            ],
        ],
    ],
];
