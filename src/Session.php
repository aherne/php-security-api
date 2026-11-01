<?php

namespace Lucinda\WebSecurity;

/**
 * Consumer-owned session used by authentication persistence.
 *
 * The consumer configures and starts the session before invoking security.
 * Implementations must propagate storage failures rather than silently ignore them.
 * No particular framework or PHP session implementation is required.
 */
interface Session
{
    /**
     * Checks whether the consumer has started a writable session
     *
     * @return bool True when session persistence operations are available
     */
    public function isStarted(): bool;

    /**
     * Reads a session entry without creating it
     *
     * @param string $key Session entry name
     * @return mixed Stored value, or null when the entry does not exist
     * @throws \Throwable If the backing store cannot be read
     */
    public function get(string $key): mixed;

    /**
     * Creates or replaces an entry in the active session
     *
     * @param string $key Session entry name
     * @param mixed $value Value to store
     * @throws \Throwable If the backing store cannot be written
     */
    public function set(string $key, mixed $value): void;

    /**
     * Rotates the active session identifier and invalidates the old identifier
     *
     * Existing data must remain available under the new identifier.
     *
     * @return bool True when rotation and old-identifier invalidation succeed
     * @throws \Throwable If the implementation cannot perform the operation
     */
    public function regenerateID(): bool;

    /**
     * Empties the entire session while leaving it active
     *
     * This includes application entries unrelated to authentication. Identifier
     * rotation is a separate operation requested by the persistence driver.
     *
     * @throws \Throwable If the backing store cannot be cleared
     */
    public function clear(): void;
}
