<?php

return [
    'default' => env('DB_CONNECTION', 'sqlite'),
    'connections' => [
        'mysql' => [
            'url' => env('DB_URL'),
            'host' => env('DB_HOST', '127.0.0.1'),
            'charset' => env('DB_CHARSET', 'utf8mb4'),
            'foreign_keys' => env('DB_FOREIGN_KEYS', true),
        ],
    ],
    'redis' => ['url' => env('REDIS_URL'), 'username' => env('REDIS_USERNAME')],
];
