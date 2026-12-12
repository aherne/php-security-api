<?php

namespace Lucinda\WebSecurity\Token;

use Lucinda\WebSecurity\Exceptions\RandomGenerationException;

/**
 * Generates a fixed-length shared secret for token encryption
 *
 * Construction generates random bytes, converts them to Base64 text,
 * replaces '+' with '.', and truncates the result to the requested length.
 * Despite the class name, the value is a secret used for key derivation,
 * not a public per-token salt. It may contain '/' and is not URL-safe Base64.
 *
 * @see Encryption
 * @see SynchronizerToken
 */
final class SaltGenerator
{
    /**
     * Random salt retained while encoding this token
     */
    private string $salt;

    /**
     * Generates and stores a shared secret of the requested character length
     *
     * @param int $length Positive output length in characters; also the number
     * of random bytes requested
     * @throws RandomGenerationException If the requested length is less than
     * one
     * @throws RandomGenerationException If secure random bytes cannot be
     * generated
     */
    public function __construct(int $length)
    {
        $this->setSalt($length);
    }

    /**
     * Generates random bytes and derives the fixed-length secret text
     *
     * @param int $length Positive output length in characters; also the number
     * of random bytes requested
     * @throws RandomGenerationException If the requested length is less than
     * one
     * @throws RandomGenerationException If secure random bytes cannot be
     * generated
     */
    private function setSalt(int $length): void
    {
        try {
            $this->salt = substr(
                strtr(base64_encode(random_bytes($length)), '+', '.'),
                0,
                $length
            );
        } catch (\Random\RandomException | \ValueError $error) {
            throw new RandomGenerationException(
                'Cannot generate security state',
                0,
                $error
            );
        }
    }

    /**
     * Gets the shared secret generated during construction
     *
     * Reading the value does not generate a new secret. Treat it as key
     * material
     * and exclude it from logs.
     *
     * @return string Generated shared secret with the requested character
     * length
     */
    public function getSalt(): string
    {
        return $this->salt;
    }
}
