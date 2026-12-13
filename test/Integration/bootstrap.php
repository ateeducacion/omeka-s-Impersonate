<?php

declare(strict_types=1);

// Runs inside an Omeka S installation; OMEKA_ROOT defaults to the path used by
// the docker-compose stack. Omeka's autoloader is registered after the module's
// development autoloader and prepended, so the real Omeka and Laminas classes
// take precedence over the unit-test stubs.
$omekaRoot = getenv('OMEKA_ROOT') ?: '/var/www/html';
if (!is_file($omekaRoot . '/bootstrap.php')) {
    fwrite(STDERR, "Omeka S was not found at $omekaRoot (set OMEKA_ROOT).\n");
    exit(1);
}
// The tests change users and settings: refuse to run anywhere but the
// disposable environment, whose configuration carries this marker.
$localConfig = $omekaRoot . '/config/local.config.php';
$config = is_file($localConfig) ? include $localConfig : [];
if (!is_array($config) || ($config['impersonate_integration_tests'] ?? false) !== true) {
    fwrite(STDERR, "Refusing to run: $omekaRoot is not the disposable integration environment.\n"
        . "Use `make test-integration` (see test/Integration/docker-compose.yml).\n");
    exit(1);
}
// Omeka's bootstrap changes the working directory; PHPUnit still resolves the
// test suite relative to the original one.
$workingDirectory = getcwd();
require $omekaRoot . '/bootstrap.php';
chdir($workingDirectory);
