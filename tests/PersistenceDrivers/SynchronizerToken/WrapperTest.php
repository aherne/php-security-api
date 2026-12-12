<?php

namespace Test\Lucinda\WebSecurity\PersistenceDrivers\SynchronizerToken;

use Lucinda\UnitTest\Validator\Objects;
use
    Lucinda\WebSecurity\PersistenceDrivers\SynchronizerToken\PersistenceDriver;
use Lucinda\WebSecurity\PersistenceDrivers\SynchronizerToken\Wrapper;
use Test\Lucinda\WebSecurity\Support\Fixture;
use Lucinda\WebSecurity\Configuration\Persistence\SynchronizerToken;

final class WrapperTest
{
    public function getDriver()
    {
        $xml = Fixture::node("synchronizer-token-wrapper");
        $configuration = new SynchronizerToken($xml);
        $driver = (new Wrapper($configuration, "127.0.0.1"))->getDriver();

        return (new Objects(
            $driver
        ))->assertInstanceOf(PersistenceDriver::class);
    }
}
