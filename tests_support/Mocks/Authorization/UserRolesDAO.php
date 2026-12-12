<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authorization;

use Lucinda\WebSecurity\DAO\UserRoles;

/**
 * Supplies controlled role assignments for authorization tests
 */
final class UserRolesDAO implements UserRoles
{
    /**
     * Role definitions or assigned role identifiers used for authorization
     */
    public static array $roles = ["USER"];

    /**
     * Returns the retained roles
     *
     * @param int | string | null $userID Local account identifier associated
     * with the security outcome
     * @return array<array-key, mixed> Role definitions or assigned role
     * identifiers used for authorization
     */
    public function getRoles(int|string|null $userID): array
    {
        return self::$roles;
    }
}
