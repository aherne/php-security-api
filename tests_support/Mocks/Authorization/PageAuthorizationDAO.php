<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authorization;

use Lucinda\WebSecurity\DAO\PageAuthorization;

/**
 * Supplies controlled page identities and public-access decisions
 */
final class PageAuthorizationDAO implements PageAuthorization
{
    /**
     * Controlled page identity supplied to the authorization double
     */
    public static ?int $pageID = 10;
    /**
     * Whether the page DAO double reports public access
     */
    public static bool $public = false;

    /**
     * Checks whether public applies to the current state
     *
     * @param int $pageID Controlled page identity supplied to the authorization
     * double
     * @return bool True when public holds for the current state
     */
    public function isPublic(int $pageID): bool
    {
        return self::$public;
    }

    /**
     * Returns the retained id
     *
     * @param string $pageURL Route URL supplied to the page-identity DAO double
     * @return ?int Controlled page identifier returned by the authorization DAO
     * double
     */
    public function getID(string $pageURL): ?int
    {
        return self::$pageID;
    }
}
