<?php

namespace Lucinda\WebSecurity\Detectors;

use Lucinda\WebSecurity\Token\SynchronizerToken;
use Lucinda\WebSecurity\Exceptions\Token\EncodingException;
use Lucinda\WebSecurity\Configuration\Csrf as Configuration;

/**
 * Performs CSRF token generation & checks based on encapsulated security > csrf
 * XML tag configuration
 */
final class CsrfToken
{
    public const DEFAULT_EXPIRATION = 10 * 60;

    /**
     * Configured validity duration in seconds
     */
    private int $expiration;
    /**
     * Positioned markup token consumed by the parser
     */
    private SynchronizerToken $token;

    /**
     * Creates an object
     *
     * @param Configuration $configuration Contents of security.csrf @
     * configuration.xml
     * @param string $ipAddress Client ip address resolved from headers
     */
    public function __construct(Configuration $configuration, string $ipAddress)
    {
        // sets secret
        $secret = $configuration->getSecret();

        // sets token
        $this->token = new SynchronizerToken($ipAddress, $secret);

        // sets expiration
        $this->expiration = $configuration->getExpirationTime();
    }

    /**
     * Encodes a token based on unique user identifier
     *
     * @param  int|string|null $userID Unique user identifier (usually an int)
     * @return string Value of synchronizer token.
     * @throws EncodingException If token encoding fails.
     */
    public function generate(int|string|null $userID): string
    {
        return $this->token->encode($userID, $this->expiration);
    }

    /**
     * Checks if a token is valid for specific uuid.
     *
     * @param string $token Value of synchronizer token
     * @param int|string|null $userID Unique user identifier (usually an int)
     * @return boolean Resolved is valid produced by this csrf token
     */
    public function isValid(string $token, int|string|null $userID): bool
    {
        try {
            return $this->token->decode($token) === $userID;
        } catch (\Exception) {
            return false;
        }
    }
}
