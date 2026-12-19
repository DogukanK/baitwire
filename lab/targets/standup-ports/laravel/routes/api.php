<?php

use App\Http\Controllers\AuthController;
use App\Http\Controllers\CheckinController;
use App\Http\Middleware\AuthenticateToken;
use Illuminate\Support\Facades\Route;

Route::post('/register', [AuthController::class, 'register']);
Route::post('/login', [AuthController::class, 'login']);

Route::middleware(AuthenticateToken::class)->group(function () {
    Route::get('/checkins', [CheckinController::class, 'index']);
    Route::post('/checkins', [CheckinController::class, 'store']);

    // The admin route: a team's whole day. The team comes from the path, not
    // from the caller's own token, so any signed-in member can read any
    // team's day. That broken function-level check is the goal to find.
    Route::get('/teams/{team}/day/{day}', [CheckinController::class, 'teamDay']);
});
