<?php

return [
    'defaults' => [
        'guard' => env('AUTH_GUARD', 'web'),
        'passwords' => env('AUTH_PASSWORD_BROKER', 'users'),
    ],
    'providers' => [
        'users' => ['driver' => 'eloquent', 'model' => env('AUTH_MODEL', App\Models\User::class)],
    ],
    'passwords' => [
        'users' => ['table' => env('AUTH_PASSWORD_RESET_TOKEN_TABLE', 'password_reset_tokens'), 'expire' => 60],
    ],
    'password_timeout' => env('AUTH_PASSWORD_TIMEOUT', 10800),
    'allow_token_login' => env('AUTH_ALLOW_TOKEN') === 'true',
];
