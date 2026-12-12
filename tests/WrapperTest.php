<?php

namespace Test\Lucinda\WebSecurity;

use Lucinda\UnitTest\Validator\Arrays;
use Lucinda\UnitTest\Validator\Objects;
use Lucinda\UnitTest\Validator\Strings;
use Lucinda\WebSecurity\Detectors\CsrfToken;
use Lucinda\WebSecurity\Packets\LoggedInUser;
use Lucinda\WebSecurity\Wrapper;
use
    Test\Lucinda\WebSecurity\Support\Mocks\Authorization\PageAuthorizationDAO;
use Test\Lucinda\WebSecurity\Support\Fixture;

final class WrapperTest
{
    public function getOutcome()
    {
        PageAuthorizationDAO::$pageID = 10;
        PageAuthorizationDAO::$public = true;
        $guestWrapper = new Wrapper(Fixture::xml(), Fixture::request("forum"));
        $guestOutcome = $guestWrapper->getOutcome();

        $configuration = Fixture::configuration();
        $request = Fixture::request("login", "POST");
        $csrf = new CsrfToken(
            $configuration->getCsrf(),
            $request->getIpAddress()
        );
        $request->setParameters([
            "username" => "person@example.com",
            "password" => "correct-password",
            "csrf" => $csrf->generate("guest")
        ]);
        $loginWrapper = new Wrapper(Fixture::xml(), $request);
        $loginOutcome = $loginWrapper->getOutcome();

        return [
            (new Arrays([$guestOutcome]))->assertIdentical([null]),
            (new Objects($loginOutcome))->assertInstanceOf(LoggedInUser::class),
            (new Arrays([$loginOutcome->getUserID()]))->assertIdentical([7]),
            (new Strings($loginOutcome->getCsrfToken()))->assertNotEmpty(),
            (new Strings($loginOutcome->getAccessToken()))->assertNotEmpty()
        ];
    }
    public function sessionContract()
    {
        $xml = Fixture::xml();
        unset($xml->security->persistence->synchronizer_token);
        $xml->security->persistence->addChild(
            "session"
        )->addAttribute("expiration", "1800");
        $session = new \Test\Lucinda\WebSecurity\Support\Mocks\Session();
        $request = Fixture::request("login", "POST");
        $csrf = new CsrfToken(
            Fixture::configuration()->getCsrf(),
            $request->getIpAddress()
        );
        $request->setParameters([
            "username" => "person@example.com",
            "password" => "correct-password",
            "csrf" => $csrf->generate("guest")
        ]);
        $outcome = (new Wrapper(
            $xml,
            $request,
            session: $session
        ))->getOutcome();
        $caught = 0;
        try {
            new Wrapper($xml, Fixture::request());
        } catch (\Lucinda\WebSecurity\Exceptions\Configuration\Exception $e) {
            $caught++;
        }
        $session->active = false;
        try {
            new Wrapper($xml, Fixture::request(), session: $session);
        } catch (
            \Lucinda\WebSecurity\Exceptions\PersistenceDrivers\Exception $e
        ) {
            $caught++;
        }
        return [
            (new Objects($outcome))->assertInstanceOf(LoggedInUser::class),
            (new Arrays(
                [$outcome->getUserID(), $session->rotations, $caught]
            ))->assertIdentical([7, 1, 2])
        ];
    }
}
