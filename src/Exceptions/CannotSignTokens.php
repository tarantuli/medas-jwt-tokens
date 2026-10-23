<?php

declare(strict_types=1);

namespace Medas\JwtTokens\Exceptions;

/**
 * create() was called in an application that has no signing key: one that only verifies tokens (asymmetric algorithm
 * with only a verification key), or one that was never configured
 */
class CannotSignTokens extends \LogicException
{
    public function __construct(string $algorithm)
    {
        parent::__construct(sprintf(
            'Cannot sign %s tokens: jwt-tokens.authentication-token-key is not set (this application can only '
                . 'verify tokens)',
            $algorithm
        ));
    }
}
