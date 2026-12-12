<?php

namespace Test\Lucinda\WebSecurity\PersistenceDrivers\Session;

use Lucinda\UnitTest\Validator\Booleans;
use Lucinda\WebSecurity\PersistenceDrivers\AuthenticationStage;
use Lucinda\WebSecurity\PersistenceDrivers\LoggedInUserInfo;
use Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Exception;
use
    Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Session\HijackException;
use Lucinda\WebSecurity\PersistenceDrivers\Session\PersistenceDriver;
use Test\Lucinda\WebSecurity\Support\Mocks\Session;

final class PersistenceDriverTest
{
    private function authentication(): LoggedInUserInfo
    {
        return new LoggedInUserInfo(7, AuthenticationStage::AUTHENTICATED);
    }

    public function save()
    {
        $session = new Session();
        $session->data["application"] = "preserved";
        $driver = new PersistenceDriver("uid", $session, 3600, "127.0.0.1");
        $driver->save($this->authentication());
        return (new Booleans($driver->load()?->getUserID() === 7
            && $session->rotations === 1
            && $session->data["application"] === "preserved"))->assertTrue();
    }

    public function load()
    {
        $session = new Session();
        $driver = new PersistenceDriver("uid", $session, 3600);
        if ($driver->load() !== null) {
            return (new Booleans(false))->assertTrue();
        }
        $driver->save($this->authentication());
        $session->data["time"] = time() + 10;
        $loaded = $driver->load();
        return (new Booleans($loaded?->getAuthenticatedStage()
            === AuthenticationStage::AUTHENTICATED
            && $session->data["time"] >= time() + 3599))->assertTrue();
    }

    public function clear()
    {
        $session = new Session();
        $session->data["application"] = "value";
        (new PersistenceDriver("uid", $session))->clear();
        return (new Booleans(
            $session->data === [] && $session->rotations === 1
        ))->assertTrue();
    }

    public function inactiveSession()
    {
        $session = new Session();
        $session->active = false;
        $driver = new PersistenceDriver("uid", $session);
        $caught = 0;
        foreach (
            [
                fn() => $driver->load(),
                fn() => $driver->save($this->authentication()),
                fn() => $driver->clear()
            ] as $operation
        ) {
            try {
                $operation();
            } catch (Exception $e) {
                $caught++;
            }
        }
        return (new Booleans(
            $caught === 3 && $session->rotations === 0 && $session->data === []
        ))->assertTrue();
    }

    public function expiration()
    {
        $session = new Session();
        $driver = new PersistenceDriver("uid", $session, 3600);
        $driver->save($this->authentication());
        $session->data["time"] = time() - 1;
        return (new Booleans(
            $driver->load() === null && $session->data === []
                && $session->rotations === 2
        ))->assertTrue();
    }

    public function disabledExpiration()
    {
        $session = new Session();
        $driver = new PersistenceDriver("uid", $session);
        $driver->save($this->authentication());
        $session->data["time"] = time() - 100;
        return (new Booleans(
            $driver->load()?->getUserID() === 7
        ))->assertTrue();
    }

    public function invalidState()
    {
        $caught = 0;
        foreach ([123, "broken", serialize(new \stdClass())] as $payload) {
            $session = new Session();
            $session->data = [
                "uid" => $payload,
                "ip" => "",
                "time" => time() + 100
            ];
            try {
                (new PersistenceDriver("uid", $session))->load();
            } catch (Exception $e) {
                if ($session->data === [] && $session->rotations === 1) {
                    $caught++;
                }
            }
        }
        $session = new Session();
        $session->data = ["uid" => serialize($this->authentication())];
        try {
            (new PersistenceDriver("uid", $session))->load();
        } catch (Exception $e) {
            if ($session->data === []) {
                $caught++;
            }
        }
        return (new Booleans($caught === 4))->assertTrue();
    }

    public function ipMismatch()
    {
        $session = new Session();
        $driver = new PersistenceDriver("uid", $session, 3600, "127.0.0.1");
        $driver->save($this->authentication());
        $session->data["ip"] = "other";
        try {
            $driver->load();
        } catch (HijackException $e) {
            return (new Booleans(
                $session->data === [] && $session->rotations === 2
            ))->assertTrue();
        }
        return (new Booleans(false))->assertTrue();
    }

    public function regenerationFailure()
    {
        $session = new Session();
        $session->canRegenerate = false;
        try {
            (new PersistenceDriver(
                "uid",
                $session
            ))->save($this->authentication());
        } catch (Exception $e) {
            return (new Booleans($session->data === []))->assertTrue();
        }
        return (new Booleans(false))->assertTrue();
    }
}
