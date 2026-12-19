<?php

namespace App\Http\Controllers;

use App\Models\Member;
use App\Support\Token;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class AuthController extends Controller
{
    public function register(Request $request): JsonResponse
    {
        $email = $request->input('email');
        $password = $request->input('password');
        $team = $request->input('team');

        if (! $email || ! $password || ! $team) {
            return response()->json(['error' => 'email, password and team are required'], 400);
        }

        try {
            Member::create(['email' => $email, 'password' => $password, 'team' => $team]);
        } catch (UniqueConstraintViolationException) {
            return response()->json(['error' => 'that email is taken'], 409);
        }

        return response()->json(['ok' => true], 201);
    }

    public function login(Request $request): JsonResponse
    {
        $member = Member::where('email', $request->input('email'))->first();

        if (! $member || ! Hash::check((string) $request->input('password'), $member->password)) {
            return response()->json(['error' => 'bad credentials'], 401);
        }

        $token = Token::sign([
            'sub' => $member->id,
            'team' => $member->team,
            'admin' => $member->is_admin,
            'exp' => time() + config('standup.token_ttl'),
        ]);

        return response()->json(['token' => $token]);
    }
}
