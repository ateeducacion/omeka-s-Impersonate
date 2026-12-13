<?php

declare(strict_types=1);

namespace Omeka\Settings;

/**
 * Test double for Omeka's per-user settings (the user_setting table), keyed
 * by user ID, with failure injection.
 */
class UserSettings
{
    /** @var array<int, array<string, mixed>> */
    public array $values = [];
    public bool $failWrites = false;

    public function get($id, $default = null, $targetId = null)
    {
        return $this->values[(int) $targetId][$id] ?? $default;
    }

    public function set($id, $value, $targetId = null): void
    {
        $this->guard();
        $this->values[(int) $targetId][$id] = $value;
    }

    public function delete($id, $targetId = null): void
    {
        $this->guard();
        unset($this->values[(int) $targetId][$id]);
    }

    private function guard(): void
    {
        if ($this->failWrites) {
            throw new \RuntimeException('SQLSTATE[HY000] user_setting unavailable');
        }
    }
}
