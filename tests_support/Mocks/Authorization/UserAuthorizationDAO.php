<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authorization;

use Lucinda\WebSecurity\DAO\UserAuthorization;

/**
 * Supplies controlled account-to-page authorization decisions
 */
final class UserAuthorizationDAO implements UserAuthorization
{
    /**
     * Authorization decision returned by the test double
     */
    public static bool $allowed = true;

    /**
     * Checks whether allowed applies to the current state
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param int $pageID Controlled page identity supplied to the authorization
     * double
     * @param string $httpRequestMethod HTTP method supplied to the
     * authorization DAO double
     * @return bool True when allowed holds for the current state
     */
    public function isAllowed(
        int|string $userID,
        int $pageID,
        string $httpRequestMethod
    ): bool {
        return self::$allowed;
    }
}
