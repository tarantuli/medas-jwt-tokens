<?php

declare(strict_types=1);

namespace Medas\JwtTokens\ConfigOptions;

use Medas\Core\{Attributes\Service, Interfaces\ConfigGroup, Interfaces\ConfigOption};

#[Service]
readonly class JwtAuthTokenLifetime implements ConfigOption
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
        return 'authentication-token-lifetime';
    }

    public function description(): string
    {
        return 'The number of seconds an authentication token stays valid after it is issued.';
    }

    public function hasDefault(): bool
    {
        return true;
    }

    // Fifteen hours: one sign-in covers a full working day, and a token that
    // leaks is dead by the next morning.
    public function default(): int
    {
        return 15 * 3600;
    }
}
