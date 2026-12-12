<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\DAO\OAuth2\UserInformation as UserInformationContract;

/**
 * Retains the controlled remote account identity used by OAuth2 tests
 */
final class UserInformation implements UserInformationContract
{
    /**
     * Returns the retained id
     *
     * @return int|string Identifier used to locate the configured entry
     */
    public function getId(): int|string
    {
        return "remote-7";
    }

    /**
     * Returns the retained name
     *
     * @return string Name identifying the selected entry
     */
    public function getName(): string
    {
        return "Test User";
    }

    /**
     * Returns the retained email
     *
     * @return string Controlled email address returned by the remote-identity
     * double
     */
    public function getEmail(): string
    {
        return "test@example.com";
    }
}
