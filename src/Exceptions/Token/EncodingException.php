<?php

namespace Lucinda\WebSecurity\Exceptions\Token;

use Lucinda\WebSecurity\Token\SynchronizerToken;
use Lucinda\WebSecurity\Token\Encryption;

/**
 * Reports failure to encode or decode a token representation
 *
 * Covers JSON conversion, encrypted-envelope parsing, authenticated
 * encryption, and authenticated decryption. It means no trustworthy decoded
 * token data was produced; it does not report validation of data that was
 * decoded successfully.
 *
 * @see Encryption
 * @see SynchronizerToken
 * @see ValidationException
 */
final class EncodingException extends \Exception
{
}
