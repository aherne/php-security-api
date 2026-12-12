<?php

namespace Test\Lucinda\WebSecurity\Support\Mocks\OAuth2;

use Lucinda\WebSecurity\DAO\OAuth2\ApprovalProvisioning;
use Lucinda\WebSecurity\DAO\OAuth2\UserInformation;
use Lucinda\WebSecurity\OAuth2ApprovalStatus;

/**
 * Captures remote identities and returns controlled account-approval outcomes
 */
final class ApprovalDAO implements ApprovalProvisioning
{
    /**
     * Account-resolution value returned by the OAuth2 DAO double
     */
    public static int|string|null $resolved = null;
    /**
     * Account-approval decision returned by the OAuth2 test double
     */
    public static OAuth2ApprovalStatus $approval
        = OAuth2ApprovalStatus::PENDING;

    /**
     * Resolves the selected input into its output representation
     *
     * @param UserInformation $userInformation Remote identity supplied to the
     * OAuth2 account DAO double
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return int|string|null Resolved resolve produced by this approval dao
     */
    public function resolve(
        UserInformation $userInformation,
        string $vendorName
    ): int|string|null {
        return self::$resolved;
    }

    /**
     * Records the remote identity awaiting account-approval processing
     *
     * @param UserInformation $userInformation Remote identity supplied to the
     * OAuth2 account DAO double
     * @param string $vendorName OAuth2 provider identifier associated with the
     * stored identity
     * @return OAuth2ApprovalStatus Resolved request approval produced by this
     * approval dao
     */
    public function requestApproval(
        UserInformation $userInformation,
        string $vendorName
    ): OAuth2ApprovalStatus {
        return self::$approval;
    }
}
