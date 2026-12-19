<?php

use App\Http\Controllers\PhotoController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return view('welcome');
});
Route::view('/about', 'about');
Route::resource('photos', PhotoController::class);
Route::get('files/{path?}', [PhotoController::class, 'file']);
Route::middleware('auth')->get('/dashboard', fn () => view('dashboard'));
Route::match(['get', 'post'], '/contact', [PhotoController::class, 'contact']);
Route::post('/search', function (Illuminate\Http\Request $request) {
    return $request->get('q');
});
