<?php

namespace Test\Lucinda\WebSecurity\Configuration\Persistence;

use Lucinda\UnitTest\Validator\Booleans;
use Lucinda\UnitTest\Validator\Integers;
use Lucinda\UnitTest\Validator\Strings;
use Lucinda\WebSecurity\Configuration\Persistence\Session;
use Test\Lucinda\WebSecurity\Support\Fixture;

final class SessionTest
{
    private function configuration(): Session
    {
        return new Session(Fixture::node("session"));
    }

    public function getParameterName()
    {
        return (new Strings(
            $this->configuration()->getParameterName()
        ))->assertEquals("authentication");
    }

    public function rejectsSessionManagementOptions()
    {
        $caught = 0;
        foreach (
            [
                "is_http_only",
                "is_https_only",
                "same_site",
                "handler"
            ] as $attribute
        ) {
            try {
                new Session(
                    new \SimpleXMLElement('<session ' . $attribute . '="1"/>')
                );
            } catch (
                \Lucinda\WebSecurity\Exceptions\Configuration\Exception $e
            ) {
                $caught++;
            }
        }
        return (new Booleans($caught === 4))->assertTrue();
    }

    public function getExpirationTime()
    {
        return (new Integers(
            $this->configuration()->getExpirationTime()
        ))->assertEquals(1800);
    }
}
