<?php

declare(strict_types=1);

namespace Medas\JwtTokens\ConfigOptions;

use Medas\Core\{Attributes\Service, Interfaces\ConfigGroup, Interfaces\ConfigOption};

/**
 * Not sensitive: for asymmetric algorithms this is the public key, which may be known to anyone
 */
#[Service]
readonly class JwtAuthTokenVerificationKey implements ConfigOption
{
    public function __construct(
        private JwtTokensGroup $group,
    )
    {
    }

    public function group(): ConfigGroup
    {
        return $this->group;
    }

    public function name(): string
    {
        return 'authentication-token-verification-key';
    }

    public function description(): string
    {
        return 'For asymmetric algorithms (RS256, ES256): the public key (PEM, or the path to a PEM file) that '
            . 'verifies tokens, for an application that accepts tokens but must not issue them. When empty, the '
            . 'public half of authentication-token-key is used (HMAC: authentication-token-key itself).';
    }

    public function hasDefault(): bool
    {
        return true;
    }

    public function default(): string
    {
        return '';
    }
}
