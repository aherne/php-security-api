<?php

namespace Lucinda\WebSecurity\Detectors;

use Lucinda\WebSecurity\Configuration\Persistence;
use Lucinda\WebSecurity\Configuration\Persistence\RememberMe;
use Lucinda\WebSecurity\Configuration\Persistence\Session;
use Lucinda\WebSecurity\Configuration\Persistence\SynchronizerToken;
use
    Lucinda\WebSecurity\PersistenceDrivers\Session\Wrapper as SessionWrapper;
use
    Lucinda\WebSecurity\PersistenceDrivers\RememberMe\Wrapper as
    RememberMeWrapper;
use
    Lucinda\WebSecurity\PersistenceDrivers\SynchronizerToken\Wrapper as
    SynchronizerTokenWrapper;
use Lucinda\WebSecurity\PersistenceDrivers\PersistenceDriver;

/**
 * Detects mechanisms for authenticated state persistence based on encapsulated
 * security > persistence XML tag configuration
 */
final class PersistenceDrivers
{
    /**
     * Configured mechanisms for saving authentication state
     *
     * @var PersistenceDriver[]
     */
    private array $persistenceDrivers = [];

    /**
     * Builds persistence drivers and forwards the consumer session when needed
     *
     * @param Persistence $configuration Parsed persistence driver configuration
     * @param string $ipAddress Client IP for authentication binding
     * @param \Lucinda\WebSecurity\Session | null $session Consumer session
     * required only for session persistence
     * @throws \Throwable If a driver configuration or required integration is
     * invalid
     */
    public function __construct(
        Persistence $configuration,
        string $ipAddress,
        ?\Lucinda\WebSecurity\Session $session = null
    ) {
        $this->setPersistenceDrivers($configuration, $ipAddress, $session);
    }

    /**
     * Reads persistence configuration and collects matching persistence
     * drivers.
     *
     * @param Persistence $configuration Parsed persistence driver configuration
     * @param string $ipAddress Client IP for authentication binding
     * @param \Lucinda\WebSecurity\Session | null $session Consumer session
     * required only for session persistence
     * @throws \Throwable If a driver configuration or required integration is
     * invalid
     */
    private function setPersistenceDrivers(
        Persistence $configuration,
        string $ipAddress,
        ?\Lucinda\WebSecurity\Session $session
    ): void {
        foreach ($configuration->getDrivers() as $driverConfiguration) {
            $wrapper = match (true) {
                $driverConfiguration instanceof Session => new SessionWrapper(
                    $driverConfiguration,
                    $ipAddress,
                    $session
                ),
                $driverConfiguration instanceof RememberMe => new RememberMeWrapper(
                    $driverConfiguration,
                    $ipAddress
                ),
                $driverConfiguration instanceof SynchronizerToken => new SynchronizerTokenWrapper(
                    $driverConfiguration,
                    $ipAddress
                )
            };
            $this->persistenceDrivers[] = $wrapper->getDriver();
        }
    }

    /**
     * Gets detected drivers for authenticated state persistence.
     *
     * @return PersistenceDriver[] Configured mechanisms for saving
     * authentication state
     */
    public function getPersistenceDrivers(): array
    {
        return $this->persistenceDrivers;
    }
}
