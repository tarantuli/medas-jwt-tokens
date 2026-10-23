<?php

declare(strict_types=1);

namespace Medas\JwtTokens\ConfigOptions;

use Medas\Core\{
    Attributes\Service,
    Interfaces\ConfigGroup,
    Interfaces\ConfigOption,
    Interfaces\IsSensitive
};

#[Service]
readonly class JwtAuthTokenKey implements ConfigOption, IsSensitive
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
        return 'authentication-token-key';
    }

    public function description(): string
    {
        return 'The key that signs authentication tokens: the shared secret for HMAC algorithms (HS256), or the '
            . 'private key (PEM, or the path to a PEM file) for asymmetric ones (RS256, ES256). Leave it empty in an '
            . 'application that only verifies tokens, and set authentication-token-verification-key instead.';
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
