<?php

declare(strict_types=1);

namespace Doctrine\DBAL;

/** Records the statements sent through Doctrine's DBAL connection. */
class Connection
{
    /** @var array<int, array{string, array}> */
    public array $statements = [];
    public int $affectedRows = 0;
    /** @var mixed */
    public $fetched = false;

    public function executeStatement(string $sql, array $params = []): int
    {
        $this->statements[] = [$sql, $params];
        return $this->affectedRows;
    }

    /** @return mixed */
    public function fetchOne(string $sql, array $params = [])
    {
        $this->statements[] = [$sql, $params];
        return $this->fetched;
    }

    /** Omeka's json_array type, as Doctrine's JsonType encodes it. */
    public function convertToDatabaseValue($value, string $type)
    {
        return json_encode($value, JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR);
    }
}
