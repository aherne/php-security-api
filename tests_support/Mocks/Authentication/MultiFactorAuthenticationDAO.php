<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\Authentication;

use Lucinda\WebSecurity\DAO\MultiFactorAuthentication;

/**
 * Retains controlled enrollment state and accepted TOTP counters
 */
final class MultiFactorAuthenticationDAO implements MultiFactorAuthentication
{
    /**
     * Whether the account double requires multi-factor authentication
     */
    public static bool $required = true;
    /**
     * Secret used to protect or validate the token
     */
    public static ?string $secret = "JBSWY3DPEHPK3PXP";
    /**
     * Controlled TOTP secret returned by the enrollment DAO double
     */
    public static ?string $setupSecret = null;
    /**
     * Highest TOTP time step accepted by the multi-factor test double
     */
    public static ?int $consumedCounter = null;

    /**
     * Checks whether required applies to the current state
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return bool True when required holds for the current state
     */
    public function isRequired(int|string $userID): bool
    {
        return self::$required;
    }

    /**
     * Returns the retained account name
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return string Account name returned by the multi-factor enrollment test
     * double
     */
    public function getAccountName(int|string $userID): string
    {
        return "user-" . $userID;
    }

    /**
     * Returns the retained secret
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return ?string Secret used to protect or validate the token
     */
    public function getSecret(int|string $userID): ?string
    {
        return self::$secret;
    }

    /**
     * Returns the retained setup secret
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return ?string Controlled TOTP secret returned by the enrollment DAO
     * double
     */
    public function getSetupSecret(int|string $userID): ?string
    {
        return self::$setupSecret;
    }

    /**
     * Retains the provisional TOTP secret in the enrollment double
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param string $secret Secret used to protect or validate the token
     * @return void
     */
    public function saveSetupSecret(int|string $userID, string $secret): void
    {
        self::$setupSecret = $secret;
    }

    /**
     * Marks the controlled account as enrolled in multi-factor authentication
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param string $secret Secret used to protect or validate the token
     * @return void
     */
    public function enable(int|string $userID, string $secret): void
    {
        self::$secret = $secret;
        self::$setupSecret = null;
    }

    /**
     * Removes the provisional TOTP secret from the enrollment double
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @return void
     */
    public function clearSetupSecret(int|string $userID): void
    {
        self::$setupSecret = null;
    }

    /**
     * Accepts a newer TOTP counter and rejects replayed counters
     *
     * @param int | string $userID Local account identifier associated with the
     * security outcome
     * @param int $counter TOTP time-step counter used to generate or consume
     * the test code
     * @return bool True when consume totp counter holds for the current state
     */
    public function consumeTotpCounter(int|string $userID, int $counter): bool
    {
        if (self::$consumedCounter === $counter) {
            return false;
        }
        self::$consumedCounter = $counter;

        return true;
    }

    /**
     * Clears the test double's retained counters or authentication state
     *
     * @return void
     */
    public static function reset(): void
    {
        self::$required = true;
        self::$secret = "JBSWY3DPEHPK3PXP";
        self::$setupSecret = null;
        self::$consumedCounter = null;
    }
}
