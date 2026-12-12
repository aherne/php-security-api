<?php

namespace Lucinda\WebSecurity\Configuration\Persistence;

use Lucinda\WebSecurity\Exceptions\Configuration\Exception;

/**
 * Parses authentication settings from security > persistence > session
 *
 * The entry name identifies serialized authentication data, not the session
 * cookie. The inherited expiration is an authentication idle timeout. Cookie
 * settings and save handlers belong to the consumer and are rejected here.
 *
 * @see \Lucinda\WebSecurity\Session
 */
final class Session extends AbstractPersistence
{
    /**
     * Authentication entry key used when parameter_name is omitted or empty
     */
    public const DEFAULT_PARAMETER_NAME = "uid";
    /**
     * Session entry containing serialized authentication state
     */
    private string $parameterName;

    /**
     * Parses the authentication entry and optional idle timeout
     *
     * @param \SimpleXMLElement $xml Session persistence XML element
     * @throws Exception If lifetime is invalid or a session-management
     * attribute is present
     */
    public function __construct(\SimpleXMLElement $xml)
    {
        foreach (
            [
                "is_http_only",
                "is_https_only",
                "same_site",
                "handler"
            ] as $attribute
        ) {
            if (isset($xml[$attribute])) {
                throw new Exception(
                    "Session attribute " . $attribute . " must be configured" .
                        " by the session " .
                        "owner, outside " .
                        "security XML"
                );
            }
        }
        $this->parameterName = !empty(
            $xml["parameter_name"]
        ) ? (string) $xml["parameter_name"] : self::DEFAULT_PARAMETER_NAME;
        $this->setExpirationTime($xml);
    }

    /**
     * Gets the session entry used for serialized authentication state
     *
     * @return string Configured entry key, or DEFAULT_PARAMETER_NAME
     */
    public function getParameterName(): string
    {
        return $this->parameterName;
    }
}
