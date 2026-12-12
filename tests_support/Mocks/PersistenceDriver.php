<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks;

use Lucinda\WebSecurity\PersistenceDrivers\LoggedInUserInfo;
use
    Lucinda\WebSecurity\PersistenceDrivers\PersistenceDriver as
    PersistenceDriverInterface;

/**
 * Records authentication saves and clears while returning controlled state
 */
final class PersistenceDriver implements PersistenceDriverInterface
{
    /**
     * Authentication state retained by the persistence double
     */
    public ?LoggedInUserInfo $stored = null;
    /**
     * Authentication-state writes recorded by the persistence double
     */
    public int $saves = 0;
    /**
     * Authentication-state removals recorded by the persistence double
     */
    public int $clears = 0;

    /**
     * Returns the controlled authentication state retained by this double
     *
     * @return ?LoggedInUserInfo Authentication state retained by the
     * persistence double
     */
    public function load(): ?LoggedInUserInfo
    {
        return $this->stored;
    }

    /**
     * Records the supplied state in this in-memory persistence double
     *
     * @param LoggedInUserInfo $authentication Authentication identity and stage
     * supplied to the persistence spy
     * @return void
     */
    public function save(LoggedInUserInfo $authentication): void
    {
        $this->stored = $authentication;
        $this->saves++;
    }

    /**
     * Clears the authentication state retained by this persistence double
     *
     * @return void
     */
    public function clear(): void
    {
        $this->stored = null;
        $this->clears++;
    }
}
