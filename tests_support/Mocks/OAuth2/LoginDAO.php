<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\DAO\OAuth2\Login;
use Lucinda\WebSecurity\DAO\OAuth2\UserInformation;

/**
 * Returns the controlled local account matching a remote identity
 */
final class LoginDAO implements Login
{
    /**
     * Result observed by this test fixture
     */
    public static int|string|null $result = 7;

    /**
     * Resolves the selected input into its output representation
     *
     * @param UserInformation $userInformation Remote identity supplied to the
     * OAuth2 account DAO double
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return int|string|null Resolved resolve produced by this login dao
     */
    public function resolve(
        UserInformation $userInformation,
        string $vendorName
    ): int|string|null {
        return self::$result;
    }
}
