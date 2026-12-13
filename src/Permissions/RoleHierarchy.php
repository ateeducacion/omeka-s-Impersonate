<?php

declare(strict_types=1);

namespace Impersonate\Permissions;

use Impersonate\Module;

/**
 * Single source of truth for the Omeka S role hierarchy used by this module.
 *
 * A role that is not listed here is never treated as a low-privileged role. It
 * may never impersonate, and only global_admin and super outrank it.
 * ImpersonationService also requires such a target role to be registered in
 * Omeka's ACL (a role another module adds), so an unknown, removed or
 * misspelled role still fails closed.
 */
final class RoleHierarchy
{
    public const DEFAULT_MINIMUM_ROLE = Module::DEFAULT_MINIMUM_ROLE;

    /**
     * Ordered from lowest to highest privileges.
     *
     * `super` is a legacy Omeka role. It is kept above `global_admin` so it can
     * never be impersonated, but it is not offered in the configuration form.
     *
     * @var array<string, int>
     */
    private const RANKS = [
        'researcher' => 1,
        'author' => 2,
        'reviewer' => 3,
        'editor' => 4,
        'site_admin' => 5,
        'global_admin' => 6,
        'super' => 7,
    ];

    /** @var string[] */
    private const CONFIGURABLE = [
        'researcher',
        'author',
        'reviewer',
        'editor',
        'site_admin',
        'global_admin',
    ];

    private function __construct()
    {
    }

    public static function isKnown(string $role): bool
    {
        return isset(self::RANKS[$role]);
    }

    public static function rank(string $role): ?int
    {
        return self::RANKS[$role] ?? null;
    }

    /**
     * A role this class does not list (one added by another module, such as
     * IsolatedSites' site_editor) cannot be ranked against Omeka's roles, and
     * inheriting from editor does not bound its privileges: only global_admin
     * and super outrank it. Whether the role exists is the caller's check.
     */
    public static function outranks(string $higher, string $lower): bool
    {
        $higherRank = self::rank($higher);
        $lowerRank = self::rank($lower);
        if ($higherRank !== null && $lowerRank === null && $lower !== '') {
            return $higherRank >= self::RANKS['global_admin'];
        }
        return $higherRank !== null && $lowerRank !== null && $higherRank > $lowerRank;
    }

    /** @return string[] */
    public static function configurableRoles(): array
    {
        return self::CONFIGURABLE;
    }

    /** @return array<string, string> */
    public static function configurableRoleLabels(): array
    {
        return [
            'researcher' => 'Researcher', // @translate
            'author' => 'Author', // @translate
            'reviewer' => 'Reviewer', // @translate
            'editor' => 'Editor', // @translate
            'site_admin' => 'Site Admin', // @translate
            'global_admin' => 'Global Administrator', // @translate
        ];
    }

    /**
     * @param mixed $value
     */
    public static function normalizeMinimumRole($value): string
    {
        if (!is_string($value)) {
            return self::DEFAULT_MINIMUM_ROLE;
        }
        $value = trim($value);
        return in_array($value, self::CONFIGURABLE, true) ? $value : self::DEFAULT_MINIMUM_ROLE;
    }

    /** @return string[] */
    public static function rolesAtLeast(string $minimumRole): array
    {
        $minimumRank = self::rank(self::normalizeMinimumRole($minimumRole));
        $roles = [];
        foreach (self::RANKS as $role => $rank) {
            if ($minimumRank !== null && $rank >= $minimumRank) {
                $roles[] = $role;
            }
        }
        return $roles;
    }
}
