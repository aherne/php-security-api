<?php

namespace Lucinda\WebSecurity\Configuration\Persistence;

use Lucinda\WebSecurity\Exceptions\Configuration\Exception;
use Lucinda\WebSecurity\Configuration\FieldValidator;

/**
 * Encapsulates common parsing of security > persistence XML tag children
 */
abstract class AbstractPersistence
{
    /**
     * Configured validity duration in seconds
     */
    protected ?int $expiration = null;

    /**
     * Detects persistence lifetime in seconds based on the optional
     * 'expiration' tag attribute
     *
     * Leaves expiration unset when the attribute is absent.
     *
     * @param \SimpleXMLElement $xml The persistence driver XML tag
     * @throws Exception If provided but not a positive integer
     */
    protected function setExpirationTime(\SimpleXMLElement $xml): void
    {
        if (!isset($xml["expiration"])) {
            return;
        }

        $validator = new FieldValidator();
        $this->expiration = $validator->getValidInteger($xml, "expiration", 1);
    }

    /**
     * Gets persistence lifetime in seconds, or null when no lifetime was
     * configured
     *
     * @return ?int Configured validity duration in seconds
     */
    public function getExpirationTime(): ?int
    {
        return $this->expiration;
    }
}
