<?php

namespace Lucinda\WebSecurity\Exceptions\PersistenceDrivers;

use
    Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Session\HijackException;

/**
 * Reports failures while saving, loading, or clearing persisted authentication
 *
 * Also reports incomplete cleanup after a coordinated save failure.
 * Token validation and session IP mismatches have separate exception types.
 *
 * @see \Lucinda\WebSecurity\Wrapper\Coordinator
 * @see HijackException
 */
final class Exception extends \Exception
{
}
