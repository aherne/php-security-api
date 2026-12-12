<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authentication;

use Lucinda\WebSecurity\DAO\Throttler\MultiFactorAuthentication;

/**
 * Records MFA penalties and exposes a controlled throttling decision
 */
final class MultiFactorAuthenticationThrottler implements MultiFactorAuthentication
{
    /**
     * Whether the throttler double currently blocks authentication
     */
    public static bool $throttled = false;
    /**
     * Failed-attempt penalties recorded by the throttler double
     */
    public static int $penalties = 0;

    /**
     * Records one failed-attempt penalty in the throttler double
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param string $ipAddress Client address associated with the request or
     * log entry
     * @return void
     */
    public function penalize(int|string $userID, string $ipAddress): void
    {
        self::$penalties++;
    }

    /**
     * Checks whether throttled applies to the current state
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param string $ipAddress Client address associated with the request or
     * log entry
     * @return bool True when throttled holds for the current state
     */
    public function isThrottled(int|string $userID, string $ipAddress): bool
    {
        return self::$throttled;
    }

    /**
     * Clears the test double's retained counters or authentication state
     *
     * @return void
     */
    public static function reset(): void
    {
        self::$throttled = false;
        self::$penalties = 0;
    }
}
