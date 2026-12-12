<?php

namespace Lucinda\WebSecurity\Exceptions\Security;

use Lucinda\WebSecurity\Security\Authorization;
use Lucinda\WebSecurity\Security\Authentication;

/**
 * Reports missing security dependencies or invalid authentication-state input
 *
 * Expected login, logout, and access rejections are represented by workflow
 * results instead. Failures originating in external DAOs or services may
 * propagate using their own exception types.
 *
 * @see Authentication
 * @see Authorization
 * @see \Lucinda\WebSecurity\PersistenceDrivers\LoggedInUserInfo
 */
final class Exception extends \Exception
{
}
