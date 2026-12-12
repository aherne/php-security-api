<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authentication;

use Lucinda\WebSecurity\DAO\Logout;

/**
 * Supplies the account-logout contract used by authentication tests
 */
final class LogoutDAO implements Logout
{
    /**
     * Result observed by this test fixture
     */
    public static bool $result = true;

    /**
     * Records the logout operation against the controlled account identity
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return bool True when logout holds for the current state
     */
    public function logout(int|string $userID): bool
    {
        return self::$result;
    }
}
