<?php

declare(strict_types=1);

namespace Omeka\Permissions;

class Acl
{
    /** @var array<string, array<string, array<string, bool>>> */
    private array $rules = [];

    /** @var array<string, true> */
    private array $roles = [];

    public function addRole(string $role): void
    {
        $this->roles[$role] = true;
    }

    public function removeRole(string $role): void
    {
        unset($this->roles[$role]);
    }

    public function hasRole($role): bool
    {
        return isset($this->roles[(string) $role]);
    }

    public function allow(string $role, string $resource, $privileges): void
    {
        foreach ((array) $privileges as $privilege) {
            $this->rules[$role][$resource][$privilege] = true;
        }
    }

    public function isAllowed($role, ?string $resource = null, ?string $privilege = null): bool
    {
        $roleName = is_object($role) && method_exists($role, 'getRole')
            ? (string) $role->getRole()
            : (string) $role;

        if ($resource === null || $privilege === null) {
            return false;
        }

        return !empty($this->rules[$roleName][$resource][$privilege]);
    }
}
