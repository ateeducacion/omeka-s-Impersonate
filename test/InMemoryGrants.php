<?php

declare(strict_types=1);

namespace ImpersonateTest;

use Impersonate\Service\ActiveImpersonationGrants;

/**
 * Impersonation grants without a database, with failure injection. Atomicity
 * is covered against MariaDB in the integration suite.
 */
class InMemoryGrants extends ActiveImpersonationGrants
{
    /** @var array<int, string> */
    public array $grants = [];
    public bool $fail = false;

    public function __construct()
    {
    }

    public function grant(int $userId, string $binding): void
    {
        $this->guard();
        $this->grants[$userId] = $binding;
    }

    public function isCurrent(int $userId, string $binding): bool
    {
        $this->guard();
        return ($this->grants[$userId] ?? null) === $binding;
    }

    public function consume(int $userId, string $binding): bool
    {
        $this->guard();
        if (($this->grants[$userId] ?? null) !== $binding) {
            return false;
        }
        unset($this->grants[$userId]);
        return true;
    }

    public function revokeAll(): void
    {
        $this->guard();
        $this->grants = [];
    }

    private function guard(): void
    {
        if ($this->fail) {
            throw new \RuntimeException('SQLSTATE[HY000] user_setting unavailable');
        }
    }
}
