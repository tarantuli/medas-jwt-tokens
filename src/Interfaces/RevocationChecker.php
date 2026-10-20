<?php

declare(strict_types=1);

namespace Medas\JwtTokens\Interfaces;

use Medas\Core\Interfaces\AuthenticationData;

/**
 * Lets an application take back tokens before they expire. A JWT holds everything
 * needed to accept it, so revoking one takes state the application keeps itself, such
 * as a moment per user before which its tokens no longer count. When an implementation
 * is registered, JwtAuthTokenController asks it about every token that is otherwise
 * valid; without one, a token counts until its `exp`.
 */
interface RevocationChecker
{
    /**
     * @param int $issuedAt The token's `iat` claim, as a Unix timestamp.
     */
    public function isRevoked(AuthenticationData $data, int $issuedAt): bool;
}
