<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\DAO\OAuth2\AutomaticProvisioning;
use Lucinda\WebSecurity\DAO\OAuth2\UserInformation;

/**
 * Captures remote identities and returns controlled account-creation outcomes
 */
final class AutomaticDAO implements AutomaticProvisioning
{
    /**
     * Account-resolution value returned by the OAuth2 DAO double
     */
    public static int|string|null $resolved = null;
    /**
     * Records created by the migration or account-creation test double
     */
    public static int|string|null $created = 8;

    /**
     * Resolves the selected input into its output representation
     *
     * @param UserInformation $userInformation Remote identity supplied to the
     * OAuth2 account DAO double
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return int|string|null Resolved resolve produced by this automatic dao
     */
    public function resolve(
        UserInformation $userInformation,
        string $vendorName
    ): int|string|null {
        return self::$resolved;
    }

    /**
     * Creates the controlled record and retains it for subsequent assertions
     *
     * @param UserInformation $userInformation Remote identity supplied to the
     * OAuth2 account DAO double
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return int|string|null Resolved create produced by this automatic dao
     */
    public function create(
        UserInformation $userInformation,
        string $vendorName
    ): int|string|null {
        return self::$created;
    }
}
