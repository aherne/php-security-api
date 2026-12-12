<?php

namespace Lucinda\WebSecurity\Exceptions;

/**
 * Reports failure to generate random security state or key material.
 *
 * Retains the original failure as the previous exception when wrapping it.
 */
final class RandomGenerationException extends \RuntimeException
{
}
