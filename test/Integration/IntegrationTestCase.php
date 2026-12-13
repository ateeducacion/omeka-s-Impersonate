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
 * Boots the real Omeka application once and restores every user and setting a
 * test changes, so the shared installation is left as it was found.
 */
abstract class IntegrationTestCase extends TestCase
{
    private static ?ServiceLocatorInterface $services = null;
    /** @var array<string, mixed> */
    private array $settingsBackup = [];
    /** @var array<int, array{role: string, is_active: int}> */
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
        foreach ($this->connection()->fetchAllAssociative('SELECT id, role, is_active FROM user') as $row) {
            $this->usersBackup[(int) $row['id']] = ['role' => $row['role'], 'is_active' => (int) $row['is_active']];
        }
        foreach (['impersonate_min_role', 'impersonate_trusted_proxies'] as $id) {
            $this->settingsBackup[$id] = $this->connection()->fetchOne('SELECT value FROM setting WHERE id = ?', [$id]);
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->usersBackup as $id => $row) {
            $this->connection()->update('user', $row, ['id' => $id]);
        }
        foreach ($this->settingsBackup as $id => $value) {
            $this->connection()->update('setting', ['value' => $value], ['id' => $id]);
        }
        $this->entityManager()->clear();
    }

    protected function user(string $email): User
    {
        $user = $this->entityManager()->getRepository(User::class)->findOneBy(['email' => $email]);
        $this->assertInstanceOf(User::class, $user, $email);
        return $user;
    }

    /** Changes a user directly in the database, as another administrator would. */
    protected function updateUser(string $email, array $values): void
    {
        $this->connection()->update('user', $values, ['email' => $email]);
        $this->entityManager()->clear();
    }

    protected function setSetting(string $id, $value): void
    {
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
