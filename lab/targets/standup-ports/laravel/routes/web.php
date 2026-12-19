<?php

use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return [
        'service' => 'standup',
        'endpoints' => ['/api/register', '/api/login', '/api/checkins', '/api/teams/<team>/day/<day>'],
    ];
});
