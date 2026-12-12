<?php

namespace Lucinda\WebSecurity\Exceptions\Packets;

use Lucinda\WebSecurity\Packets\Throttling;

/**
 * Exception risen by Throttling class if an invalid ResultStatus is supplied
 *
 * @see Throttling::setStatus()
 */
final class Exception extends \Exception
{
}
