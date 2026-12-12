<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks;

/**
 * In-memory consumer implementation: tests do not need native PHP sessions.
 */
final class Session implements \Lucinda\WebSecurity\Session
{
    /**
     * Fixture data used to arrange the assertion
     */
    public array $data = [];
    /**
     * Whether the session test double reports an active session
     */
    public bool $active = true;
    /**
     * Whether the session double accepts identifier rotation
     */
    public bool $canRegenerate = true;
    /**
     * Identifier-rotation attempts recorded by the session double
     */
    public int $rotations = 0;

    /**
     * Checks whether started applies to the current state
     *
     * @return bool Whether the session test double reports an active session
     */
    public function isStarted(): bool
    {
        return $this->active;
    }
    /**
     * Returns the controlled value retained for the requested key
     *
     * @param string $key Lookup key used to select the stored entry
     * @return mixed Value selected by the supplied key, or the
     * operation-specific fallback
     */
    public function get(string $key): mixed
    {
        return $this->data[$key] ?? null;
    }
    /**
     * Replaces the controlled value retained for the requested key
     *
     * @param string $key Lookup key used to select the stored entry
     * @param mixed $value Controlled value supplied by this test fixture
     * @return void
     */
    public function set(string $key, mixed $value): void
    {
        $this->data[$key] = $value;
    }
    /**
     * Clears the authentication state retained by this persistence double
     *
     * @return void
     */
    public function clear(): void
    {
        $this->data = [];
    }
    /**
     * Records a session rotation and returns its configured outcome
     *
     * @return bool Whether the session double accepts identifier rotation
     */
    public function regenerateID(): bool
    {
        $this->rotations++;
        return $this->canRegenerate;
    }
}
