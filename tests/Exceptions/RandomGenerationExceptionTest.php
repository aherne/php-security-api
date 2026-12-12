<?php

namespace Test\Lucinda\WebSecurity\Exceptions;

use Lucinda\WebSecurity\Exceptions\RandomGenerationException;
use Lucinda\UnitTest\Validator\Booleans;
use Lucinda\UnitTest\Validator\Strings;

final class RandomGenerationExceptionTest
{
    public function preservesCatchContract(): array
    {
        $cause = new \RuntimeException('native failure');
        $error = new RandomGenerationException('storage failure', 7, $cause);
        return [
            (new Booleans($error instanceof \RuntimeException))->assertTrue(),
            (new Booleans($error->getPrevious() === $cause))->assertTrue(),
            (new Strings($error->getMessage()))->assertEquals(
                'storage failure'
            ),
        ];
    }
}
