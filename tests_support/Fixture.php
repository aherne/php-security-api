<?php

namespace Test\Lucinda\WebSecurity\Support;

use Lucinda\WebSecurity\Configuration;
use Lucinda\WebSecurity\Request;

/**
 * Builds fresh XML settings and controlled requests for the package tests
 */
final class Fixture
{
    private const XML_FILE = __DIR__ . '/../tests_config/fixtures.xml';
    /**
     * Parsed document containing the nodes to validate or render
     */
    private static ?\SimpleXMLElement $document = null;

    /**
     * Builds security configuration from the controlled fixture XML
     *
     * @param bool $withMfa Whether the generated security configuration enables
     * multi-factor login
     * @return Configuration Resolved configuration produced by this fixture
     */
    public static function configuration(bool $withMfa = false): Configuration
    {
        return new Configuration(self::xml($withMfa));
    }

    /**
     * Builds or loads the XML settings used by the fixture
     *
     * @param bool $withMfa Whether the generated security configuration enables
     * multi-factor login
     * @return \SimpleXMLElement Resolved xml produced by this fixture
     */
    public static function xml(bool $withMfa = false): \SimpleXMLElement
    {
        $fixture = $withMfa ? "application-mfa" : "application";

        return self::node($fixture);
    }

    /**
     * Selects a fixture XML node without retaining its parent document
     *
     * @param string $fixture Fixture identifier selecting a named XML example
     * from the test catalog
     * @return \SimpleXMLElement Resolved node produced by this fixture
     * @throws \InvalidArgumentException If the isolated test fixture cannot be
     * arranged or completed
     * @throws \RuntimeException If the isolated test fixture cannot be arranged
     * or completed
     */
    public static function node(string $fixture): \SimpleXMLElement
    {
        if (!preg_match('/\A[a-z0-9-]+\z/', $fixture)) {
            throw new \InvalidArgumentException("Invalid XML test fixture " .
                "name: " . $fixture);
        }

        $document = self::document();
        $matches = $document->xpath("//*[@fixture='" . $fixture . "']");
        if (empty($matches)) {
            throw new \RuntimeException("Unknown XML test fixture: "
                . $fixture);
        }

        $xml = $matches[0]->asXML();
        if ($xml === false) {
            throw new \RuntimeException("Unable to copy XML test fixture: "
                . $fixture);
        }

        $node = new \SimpleXMLElement($xml);
        unset($node["fixture"]);

        return $node;
    }

    /**
     * Loads or creates the XML or markup document used by the fixture
     *
     * @return \SimpleXMLElement Resolved document produced by this fixture
     * @throws \RuntimeException If the isolated test fixture cannot be arranged
     * or completed
     */
    private static function document(): \SimpleXMLElement
    {
        if (self::$document === null) {
            $document = simplexml_load_file(
                self::XML_FILE,
                \SimpleXMLElement::class,
                LIBXML_NONET
            );
            if ($document === false) {
                throw new \RuntimeException("Unable to load XML test fixtures");
            }
            self::$document = $document;
        }

        return self::$document;
    }

    /**
     * Builds the controlled request used by the surrounding test scenario
     *
     * @param string $uri Application-relative URI associated with the request
     * @param string $method Method name selected for execution
     * @param array $parameters Request input values indexed by parameter name
     * @param string $accessToken Access token authorizing the provider request
     * @return Request Resolved request produced by this fixture
     */
    public static function request(
        string $uri = "home",
        string $method = "GET",
        array $parameters = [],
        string $accessToken = ""
    ): Request {
        $request = new Request();
        $request->setUri($uri);
        $request->setContextPath("/app/");
        $request->setIpAddress("127.0.0.1");
        $request->setMethod($method);
        $request->setParameters($parameters);
        $request->setAccessToken($accessToken);

        return $request;
    }
}
