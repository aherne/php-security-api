<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authentication;

use Lucinda\WebSecurity\DAO\FormLogin;

/**
 * Returns controlled account identities for form-authentication tests
 */
final class FormLoginDAO implements FormLogin
{
    /**
     * Result observed by this test fixture
     */
    public static int|string|null $result = 7;

    /**
     * Returns the configured account identity for the controlled login attempt
     *
     * @param string $username User name supplied for authentication
     * @param string $password Secret used to authenticate the connection
     * @return int|string|null Resolved login produced by this form login dao
     */
    public function login(string $username, string $password): int|string|null
    {
        return self::$result;
    }
}
