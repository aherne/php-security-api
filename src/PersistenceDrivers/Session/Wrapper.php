<?php

namespace Lucinda\WebSecurity\PersistenceDrivers\Session;

use Lucinda\WebSecurity\Configuration\Persistence\Session as Configuration;
use Lucinda\WebSecurity\Exceptions\Configuration\Exception;
use Lucinda\WebSecurity\Session;
use Lucinda\WebSecurity\PersistenceDrivers\Wrapper as AbstractWrapper;

/**
 * Constructs authentication persistence around a consumer-owned session
 *
 * Only the authentication entry name and idle timeout come from security XML.
 * Session configuration, startup and save-handler registration belong to the
 * consumer. Construction requires an adapter; load() checks its active state.
 *
 * @see Session
 * @see PersistenceDriver
 */
final class Wrapper extends AbstractWrapper
{
    /**
     * Builds the session authentication driver without changing session state
     *
     * @param Configuration $configuration Authentication entry and idle timeout
     * @param string $ipAddress Client IP for binding, or an empty string to
     * disable it
     * @param Session | null $session Consumer implementation required for this
     * driver
     * @throws Exception If no session implementation is supplied
     */
    public function __construct(
        Configuration $configuration,
        string $ipAddress,
        ?Session $session = null
    ) {
        if ($session === null) {
            throw new Exception(
                "Session persistence requires a Session " .
                    "implementation supplied to the security wrapper"
            );
        }
        $this->driver = new PersistenceDriver(
            $configuration->getParameterName(),
            $session,
            $configuration->getExpirationTime() ?? 0,
            $ipAddress
        );
    }
}
