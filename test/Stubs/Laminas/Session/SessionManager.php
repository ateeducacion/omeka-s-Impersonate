<?php

declare(strict_types=1);

namespace Laminas\Session;

use Laminas\Session\Storage\ArrayStorage;

/**
 * Test double for the Laminas session manager. Like the real one, regenerateId()
 * returns nothing useful, so callers must compare getId() before and after.
 */
class SessionManager
{
    private ArrayStorage $storage;
    private string $id = 'session-1';
    private int $generation = 1;
    /** When true, regenerateId() silently keeps the old identifier. */
    public bool $failRegeneration = false;
    public int $destroyed = 0;
    public ?array $destroyOptions = null;

    public function __construct()
    {
        $this->storage = new ArrayStorage();
    }

    public function setStorage(ArrayStorage $storage): void
    {
        $this->storage = $storage;
    }

    public function getStorage(): ArrayStorage
    {
        return $this->storage;
    }

    public function getId(): string
    {
        return $this->id;
    }

    public function regenerateId(bool $deleteOldSession = true)
    {
        if (!$this->failRegeneration) {
            $this->id = 'session-' . (++$this->generation);
        }
        return $this;
    }

    public function destroy(?array $options = null): void
    {
        $this->destroyed++;
        $this->destroyOptions = $options;
        $this->storage = new ArrayStorage();
        $this->id = '';
    }
}
