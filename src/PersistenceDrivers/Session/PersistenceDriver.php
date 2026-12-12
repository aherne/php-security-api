<?php

namespace Lucinda\WebSecurity\PersistenceDrivers\Session;

use
    Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Session\HijackException;
use Lucinda\WebSecurity\Session;
use Lucinda\WebSecurity\PersistenceDrivers\LoggedInUserInfo;
use
    Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Exception as
    PersistenceException;
use Lucinda\WebSecurity\PersistenceDrivers\PersistenceDriver as DriverContract;

/**
 * Persists authentication state through a session contract with IP and
 * expiration checks
 *
 * Loading requires an active consumer-owned session and refreshes its idle
 * deadline. Saving requires an active session and regenerates its ID. Clearing
 * empties the entire session, not only the authentication entry.
 *
 * @see Wrapper
 * @see \Lucinda\WebSecurity\PersistenceDrivers\LoggedInUserInfo
 */
final class PersistenceDriver implements DriverContract
{
    /**
     * Client IP used to validate stored authentication metadata
     */
    private string $current_ip;
    /**
     * Session entry containing the serialized authentication payload
     */
    private string $parameterName;
    /**
     * Consumer-owned session used for all reads, writes and lifecycle requests
     */
    private Session $session;
    /**
     * Authentication idle timeout in seconds; zero disables expiry checking
     */
    private int $expirationTime;

    /**
     * Creates a session persistence driver without starting a session
     *
     * @param string $parameterName Session entry containing serialized
     * authentication state
     * @param Session $session Consumer-owned session implementation
     * @param int $expirationTime Authentication idle timeout in seconds; zero
     * disables expiry
     * @param string $ip Client IP for binding, or an empty string when IP
     * binding is disabled
     */
    public function __construct(
        string $parameterName,
        Session $session,
        int $expirationTime = 0,
        string $ip = ""
    ) {
        $this->current_ip = $ip;
        $this->parameterName = $parameterName;
        $this->session = $session;
        $this->expirationTime = $expirationTime;
    }

    /**
     * Stores authentication state in the active session and regenerates its ID
     *
     * Records the client IP and sets a new idle deadline from the configured
     * duration. The old session ID is deleted during regeneration.
     *
     * @param LoggedInUserInfo $authentication Authentication state to persist
     * @throws PersistenceException If the session is inactive or its ID cannot
     * be regenerated
     */
    public function save(LoggedInUserInfo $authentication): void
    {
        if (!$this->session->isStarted()) {
            throw new PersistenceException(
                "Cannot save authentication into an inactive session!"
            );
        }

        if (!$this->session->regenerateID()) {
            throw new PersistenceException("Unable to regenerate session ID!");
        }

        $this->session->set($this->parameterName, serialize($authentication));
        $this->session->set("ip", $this->current_ip);
        $this->session->set("time", time() + $this->expirationTime);
    }

    /**
     * Restores authentication state from the session
     *
     * Requires an active session. Validates stored metadata, checks the client
     * IP and idle deadline, and refreshes the deadline before restoring the
     * payload. Attempts to clear the entire session for invalid or expired
     * state. A zero configured duration disables the driver's idle expiry
     * check.
     *
     * @return LoggedInUserInfo | null Stored authentication state, or null when
     * absent or expired
     * @throws HijackException If the recorded IP differs from the current IP
     * and cleanup succeeds
     * @throws PersistenceException If the session is inactive, payload
     * validation fails, or ID rotation fails
     * @throws \Throwable If the consumer session implementation fails
     */
    public function load(): ?LoggedInUserInfo
    {
        // Session lifecycle belongs to the consumer.
        if (!$this->session->isStarted()) {
            throw new PersistenceException(
                "Session persistence requires an active session; " .
                    "configure and start it before invoking security"
            );
        }

        $payload = $this->session->get($this->parameterName);
        $ip = $this->session->get("ip");
        $deadline = $this->session->get("time");

        // do nothing if session does not include uid
        if (empty($payload)) {
            return null;
        }

        if (
            !is_string($payload)
            || !is_string($ip)
            || !is_int($deadline)
        ) {
            $this->clear();
            throw new PersistenceException("Session metadata is invalid");
        }

        // session hijacking prevention: session id is tied to a single ip
        if ($this->current_ip != $ip) {
            $this->clear();
            throw new HijackException("Session hijacking attempt!");
        }

        // Invalidate authentication after its independent idle deadline.
        if ($this->expirationTime && time() > $deadline) {
            $this->clear();
            return null;
        }

        // update last time
        $this->session->set("time", time() + $this->expirationTime);

        try {
            $result = @unserialize(
                $payload,
                ["allowed_classes" => [LoggedInUserInfo::class]]
            );
        } catch (\Throwable $exception) {
            $this->clear();

            throw new PersistenceException(
                "Session data is invalid",
                0,
                $exception
            );
        }

        if (!$result instanceof LoggedInUserInfo) {
            $this->clear();
            throw new PersistenceException("Session data is invalid");
        }
        return $result;
    }

    /**
     * Empties the entire active session and regenerates its ID
     *
     * Removes all session entries, including application data unrelated to
     * authentication, and deletes the old session ID during regeneration.
     *
     * @throws PersistenceException If the session is inactive or its ID cannot
     * be regenerated
     */
    public function clear(): void
    {
        if (!$this->session->isStarted()) {
            throw new PersistenceException(
                "Cannot clear an inactive session!"
            );
        }

        $this->session->clear();

        if (!$this->session->regenerateID()) {
            throw new PersistenceException(
                "Unable to regenerate session ID!"
            );
        }
    }
}
