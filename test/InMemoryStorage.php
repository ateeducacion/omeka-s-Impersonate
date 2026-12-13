<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Laminas\Authentication\Storage\StorageInterface;

/**
 * Simple in-memory authentication storage for testing purposes.
 */
final class InMemoryStorage implements StorageInterface
{
    /** @var mixed|null */
    private $data;
    /** @var array<int, mixed> Every identity written, in order. */
    public array $writes = [];
    /** Failure injection: make the next writes throw. */
    public bool $failWrites = false;
    /** Failure injection: make reads throw. */
    public bool $failReads = false;
    /** Failure injection: make clear() throw. */
    public bool $failClears = false;

    public function isEmpty(): bool
    {
        if ($this->failReads) {
            throw new \RuntimeException('authentication storage unavailable');
        }
        return $this->data === null;
    }

    /** @return mixed|null */
    public function read()
    {
        if ($this->failReads) {
            throw new \RuntimeException('authentication storage unavailable');
        }
        return $this->data;
    }

    /** @param mixed $contents */
    public function write($contents): void
    {
        if ($this->failWrites) {
            throw new \RuntimeException('authentication storage unavailable');
        }
        $this->writes[] = $contents;
        $this->data = $contents;
    }

    public function clear(): void
    {
        if ($this->failClears) {
            throw new \RuntimeException('authentication storage unavailable');
        }
        $this->data = null;
    }
}
