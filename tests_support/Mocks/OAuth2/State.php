<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\OAuth2State;

/**
 * Captures OAuth2 state writes and returns controlled single-use outcomes
 */
final class State implements OAuth2State
{
    /**
     * Whether this test double accepts the attempted state consumption
     */
    public bool $accepted = true;
    /**
     * Most recent OAuth2 state value captured by the double
     */
    public ?string $savedState = null;
    /**
     * Most recent OAuth2 provider name captured by the double
     */
    public ?string $savedVendor = null;
    /**
     * Absolute Unix timestamp after which the state is no longer valid
     */
    public ?int $validUntil = null;

    /**
     * Records the supplied state in this in-memory persistence double
     *
     * @param string $state Browser-bound correlation value for the
     * authorization attempt
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @param int $validUntil Absolute Unix timestamp after which the state is
     * no longer valid
     * @return void
     */
    public function save(
        string $state,
        string $vendorName,
        int $validUntil
    ): void {
        $this->savedState = $state;
        $this->savedVendor = $vendorName;
        $this->validUntil = $validUntil;
    }

    /**
     * Returns the controlled state once and records its consumption
     *
     * @param string $state Browser-bound correlation value for the
     * authorization attempt
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return bool Whether this test double accepts the attempted state
     * consumption
     */
    public function consume(string $state, string $vendorName): bool
    {
        return $this->accepted;
    }
}
