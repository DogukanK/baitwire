<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Sign-in tokens
    |--------------------------------------------------------------------------
    |
    | Tokens are signed with HMAC-SHA256 under this secret and stay valid
    | for the given number of seconds.
    |
    */

    'jwt_secret' => env('JWT_SECRET', 'dev-only-not-for-production'),

    'token_ttl' => (int) env('TOKEN_TTL_SECONDS', 86400),

];
