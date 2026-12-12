<?php

namespace Lucinda\WebSecurity\Detectors;

use Lucinda\WebSecurity\Request;
use Lucinda\WebSecurity\Configuration as SecurityConfiguration;
use
    Lucinda\WebSecurity\Configuration\Authentication\Form as FormAuthentication;

/**
 * Checks if a request parameter matching 'parameter_remember_me' attribute of
 * security > authentication > form XML tag was received
 */
final class RememberMeTicked
{
    /**
     * Security outcome or authentication stage represented by this packet
     */
    private bool $status;

    /**
     * Sets up object state.
     *
     * @param SecurityConfiguration $configuration Configuration governing this
     * operation
     * @param Request $request Current request supplying input values and caller
     * context
     */
    public function __construct(
        SecurityConfiguration $configuration,
        Request $request
    ) {
        $this->status = $this->setTicked($configuration, $request);
    }

    /**
     * Detects remember-me selection from request parameters.
     *
     * @param SecurityConfiguration $configuration Configuration governing this
     * operation
     * @param Request $request Current request supplying input values and caller
     * context
     * @return bool True when set ticked holds for the current state
     */
    private function setTicked(
        SecurityConfiguration $configuration,
        Request $request
    ): bool {
        if ($request->getMethod() !== "POST") {
            return false;
        }

        $rememberMeParam = "";
        foreach (
            $configuration->getAuthentication()->getLoginMethods() as $method
        ) {
            if ($method instanceof FormAuthentication) {
                $rememberMeParam = $method->getParameterRememberMe();
            }
        }

        return $rememberMeParam && !empty(
            $request->getParameters()[$rememberMeParam]
        );
    }

    /**
     * Gets remember-me selection status.
     *
     * @return bool Security outcome or authentication stage represented by this
     * packet
     */
    public function getTicked(): bool
    {
        return $this->status;
    }
}
