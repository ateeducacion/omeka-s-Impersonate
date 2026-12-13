<?php

declare(strict_types=1);

namespace ImpersonateTest\Integration;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManager;
use Laminas\ServiceManager\ServiceLocatorInterface;
use Omeka\Entity\User;
use Omeka\Mvc\Application;
use PHPUnit\Framework\TestCase;

/**
 * Boots the real Omeka application once. Tests run only in the disposable
 * environment (see bootstrap.php), which is thrown away after each run; within
 * a run, the fixture users and the module settings a test changes are put back
 * so tests stay independent. Nothing else is touched.
 */
abstract class IntegrationTestCase extends TestCase
{
    /** The blueprint.json users the tests sign in as or change. */
    protected const FIXTURE_USERS = [
        'admin@example.com',
        'siteadmin@example.com',
        'editor@example.com',
        'author@example.com',
        'reviewer@example.com',
        'researcher@example.com',
    ];
    private const MODULE_SETTINGS = ['impersonate_min_role', 'impersonate_trusted_proxies'];

    private static ?ServiceLocatorInterface $services = null;
    /** @var array<string, mixed> */
    private array $settingsBackup = [];
    /** @var array<string, array{role: string, is_active: int}> */
    private array $usersBackup = [];

    protected static function services(): ServiceLocatorInterface
    {
        if (self::$services === null) {
            $application = Application::init(require OMEKA_PATH . '/application/config/application.config.php');
            self::$services = $application->getServiceManager();
        }
        return self::$services;
    }

    protected function connection(): Connection
    {
        return self::services()->get('Omeka\Connection');
    }

    protected function entityManager(): EntityManager
    {
        return self::services()->get('Omeka\EntityManager');
    }

    protected function setUp(): void
    {
        $rows = $this->connection()->fetchAllAssociative(
            'SELECT email, role, is_active FROM user WHERE email IN (?)',
            [self::FIXTURE_USERS],
            [Connection::PARAM_STR_ARRAY]
        );
        $this->assertCount(count(self::FIXTURE_USERS), $rows, 'the blueprint fixtures are loaded');
        foreach ($rows as $row) {
            $this->usersBackup[$row['email']] = ['role' => $row['role'], 'is_active' => (int) $row['is_active']];
        }
        foreach (self::MODULE_SETTINGS as $id) {
            $this->settingsBackup[$id] = $this->connection()->fetchOne('SELECT value FROM setting WHERE id = ?', [$id]);
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->usersBackup as $email => $row) {
            $this->connection()->update('user', $row, ['email' => $email]);
        }
        foreach ($this->settingsBackup as $id => $value) {
            if ($value !== false) {
                $this->connection()->update('setting', ['value' => $value], ['id' => $id]);
            }
        }
        // Server-side records of impersonations the test left open.
        $this->connection()->delete('user_setting', ['id' => 'impersonate_active_session']);
        $this->entityManager()->clear();
    }

    protected function user(string $email): User
    {
        $user = $this->entityManager()->getRepository(User::class)->findOneBy(['email' => $email]);
        $this->assertInstanceOf(User::class, $user, $email);
        return $user;
    }

    /** Changes a fixture user directly in the database, as another administrator would. */
    protected function updateUser(string $email, array $values): void
    {
        $this->assertContains($email, self::FIXTURE_USERS);
        $this->connection()->update('user', $values, ['email' => $email]);
        $this->entityManager()->clear();
    }

    protected function setSetting(string $id, $value): void
    {
        $this->assertContains($id, self::MODULE_SETTINGS);
        $this->connection()->update('setting', ['value' => json_encode($value)], ['id' => $id]);
    }

    /**
     * @return array<int, array{event: string, payload: array, line: string}>
     *   Audit events appended to Omeka's application log since $offset.
     */
    protected function auditEventsSince(string $path, int $offset): array
    {
        clearstatcache();
        $handle = fopen($path, 'r');
        fseek($handle, $offset);
        $events = [];
        while (($line = fgets($handle)) !== false) {
            if (preg_match('/ (impersonation\.[a-z_]+) (\{.*\})$/', rtrim($line), $match)) {
                $events[] = ['event' => $match[1], 'payload' => json_decode($match[2], true), 'line' => $line];
            }
        }
        fclose($handle);
        return $events;
    }

    protected static function logPath(): string
    {
        return self::services()->get('Config')['logger']['path'];
    }

    protected static function logSize(): int
    {
        clearstatcache();
        return is_file(self::logPath()) ? filesize(self::logPath()) : 0;
    }
}
