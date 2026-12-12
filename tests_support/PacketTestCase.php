<?php

namespace Test\Lucinda\WebSecurity\Support;

use Lucinda\UnitTest\Validator\Arrays;
use Lucinda\UnitTest\Validator\Integers;
use Lucinda\UnitTest\Validator\Strings;
use Lucinda\WebSecurity\Packets\Packet;
use Lucinda\WebSecurity\Security\FailureReason;

/**
 * Supplies field-retention assertions shared by security outcome packets
 */
abstract class PacketTestCase
{
    /**
     * Creates the security outcome packet used by the packet-contract checks
     *
     * @return Packet Resolved packet produced by this packet test case
     */
    abstract protected function packet(): Packet;

    /**
     * Checks that the packet retains its assigned local account identity
     *
     * @return \Lucinda\UnitTest\Result Assertion result for the observed API
     * behavior
     */
    protected function assertUserID()
    {
        $packet = $this->packet();
        $packet->setUserID(42);

        return (new Integers($packet->getUserID()))->assertEquals(42);
    }

    /**
     * Checks that the packet retains its assigned callback route
     *
     * @return \Lucinda\UnitTest\Result Assertion result for the observed API
     * behavior
     */
    protected function assertCallback()
    {
        $packet = $this->packet();
        $packet->setCallback("/next");

        return (new Strings($packet->getCallback()))->assertEquals("/next");
    }

    /**
     * Checks that the packet retains its assigned rejection reason
     *
     * @return \Lucinda\UnitTest\Result Assertion result for the observed API
     * behavior
     */
    protected function assertFailureReason()
    {
        $packet = $this->packet();
        $packet->setFailureReason(FailureReason::FORM_CREDENTIALS_REJECTED);
        $actual = $packet->getFailureReason();

        return (new Arrays(
            [$actual]
        ))->assertIdentical([FailureReason::FORM_CREDENTIALS_REJECTED]);
    }

    /**
     * Checks that the packet retains its assigned provider access token
     *
     * @return \Lucinda\UnitTest\Result Assertion result for the observed API
     * behavior
     */
    protected function assertAccessToken()
    {
        $packet = $this->packet();
        $packet->setAccessToken("access-token");

        return (new Strings(
            $packet->getAccessToken()
        ))->assertEquals("access-token");
    }
}
