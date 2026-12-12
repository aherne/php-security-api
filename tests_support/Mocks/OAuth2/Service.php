<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\OAuth2Service;

/**
 * Supplies controlled provider identity and authorization URL responses
 */
final class Service implements OAuth2Service
{
    /**
     * State value supplied to the OAuth2 callback double
     */
    public ?string $receivedState = null;

    /**
     * Returns the retained authorization code endpoint
     *
     * @param string $state Browser-bound correlation value for the
     * authorization attempt
     * @return string Controlled authorization URL returned by the provider
     * double
     */
    public function getAuthorizationCodeEndpoint(string $state): string
    {
        $this->receivedState = $state;

        return "https://provider.example/authorize?state=" . $state;
    }

    /**
     * Returns the retained access token
     *
     * @param string $authorizationCode Authorization code returned by the
     * provider redirect
     * @return string Access token authorizing the provider request
     */
    public function getAccessToken(string $authorizationCode): string
    {
        return "provider-token";
    }

    /**
     * Retrieves and normalizes the remote profile for the supplied access token
     *
     * @param string $accessToken Access token authorizing the provider request
     * @return \Lucinda\WebSecurity\DAO\OAuth2\UserInformation Account and
     * authentication-stage information loaded by persistence
     */
    public function getUserInfo(
        string $accessToken
    ): \Lucinda\WebSecurity\DAO\OAuth2\UserInformation {
        return new UserInformation();
    }
}
