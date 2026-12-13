<?php

declare(strict_types=1);

namespace Impersonate\Service;

use Doctrine\DBAL\Connection;

/**
 * The record of each administrator's one active impersonation: the session
 * fingerprint it is bound to, kept in Omeka's user_setting table under the
 * administrator's user ID.
 *
 * The SQL runs on MySQL/MariaDB and on the SQLite support of Omeka S builds
 * such as the Omeka S Playground. The value is compared byte for byte
 * through HEX(): MySQL's unicode_ci collation would ignore case, and SQLite
 * has no BINARY operator.
 *
 * Every operation is a single SQL statement on the row itself, never a read
 * followed by a write and never Omeka's per-request settings cache: whether a
 * grant was consumed or revoked is decided by the database, so of two
 * concurrent requests exactly one can succeed.
 */
class ActiveImpersonationGrants
{
    public const SETTING_ID = 'impersonate_active_session';

    private Connection $connection;

    public function __construct(Connection $connection)
    {
        $this->connection = $connection;
    }

    /** Records the grant, replacing any older one of the same administrator. */
    public function grant(int $userId, string $binding): void
    {
        $this->connection->executeStatement(
            'INSERT INTO user_setting (id, user_id, value) VALUES (?, ?, ?)'
            . ' ON DUPLICATE KEY UPDATE value = VALUES(value)',
            [self::SETTING_ID, $userId, $this->encode($binding)]
        );
    }

    public function isCurrent(int $userId, string $binding): bool
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
            [self::SETTING_ID, $userId, $this->encode($binding)]
        ) === 1;
    }

    /**
     * Deletes the grant only if it still holds this binding. True when this
     * call deleted it: false when it was already consumed, revoked or
     * replaced by a newer impersonation, whose record is left alone.
     */
    public function consume(int $userId, string $binding): bool
    {
        return (int) $this->connection->executeStatement(
            'DELETE FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
            [self::SETTING_ID, $userId, $this->encode($binding)]
        ) === 1;
    }

    /** Revokes every administrator's grant: on deactivation and uninstall. */
    public function revokeAll(): void
    {
        $this->connection->executeStatement('DELETE FROM user_setting WHERE id = ?', [self::SETTING_ID]);
    }

    /** The stored form: Omeka keeps user setting values as JSON. */
    private function encode(string $binding): string
    {
        return (string) $this->connection->convertToDatabaseValue($binding, 'json_array');
    }
}
