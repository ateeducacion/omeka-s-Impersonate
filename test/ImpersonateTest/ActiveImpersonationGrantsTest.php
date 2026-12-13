<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Doctrine\DBAL\Connection;
use Impersonate\Service\ActiveImpersonationGrants;
use PHPUnit\Framework\TestCase;

/**
 * The statements sent to the database. That each is atomic, and how they
 * behave under concurrency, is verified against MariaDB in the integration
 * suite (ConcurrencyTest).
 */
final class ActiveImpersonationGrantsTest extends TestCase
{
    private const BINDING = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    public function testEachOperationIsOneConditionalStatementOnTheJsonValue(): void
    {
        $connection = new Connection();
        $grants = new ActiveImpersonationGrants($connection);
        $json = '"' . self::BINDING . '"';

        $grants->grant(7, self::BINDING);
        $connection->fetched = '1';
        $this->assertTrue($grants->isCurrent(7, self::BINDING));
        $connection->fetched = '0';
        $this->assertFalse($grants->isCurrent(7, self::BINDING));
        $connection->affectedRows = 1;
        $this->assertTrue($grants->consume(7, self::BINDING));
        $connection->affectedRows = 0;
        $this->assertFalse($grants->consume(7, self::BINDING), 'already consumed, revoked or replaced');

        $this->assertSame([
            [
                'INSERT INTO user_setting (id, user_id, value) VALUES (?, ?, ?)'
                . ' ON DUPLICATE KEY UPDATE value = VALUES(value)',
                ['impersonate_active_session', 7, $json],
            ],
            [
                'SELECT COUNT(*) FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
                ['impersonate_active_session', 7, $json],
            ],
            [
                'SELECT COUNT(*) FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
                ['impersonate_active_session', 7, $json],
            ],
            [
                'DELETE FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
                ['impersonate_active_session', 7, $json],
            ],
            [
                'DELETE FROM user_setting WHERE id = ? AND user_id = ? AND HEX(value) = HEX(?)',
                ['impersonate_active_session', 7, $json],
            ],
        ], $connection->statements);
    }
}
