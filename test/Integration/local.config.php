<?php

/*
 * Omeka configuration of the disposable integration environment only
 * (test/Integration/docker-compose.yml). Never copy it to a real installation:
 * the marker below allows the integration tests to change users and settings.
 */
return [
    'logger' => [
        'log' => true,
    ],
    'impersonate_integration_tests' => true,
];
