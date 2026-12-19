<?php

namespace App\Http\Middleware;

use App\Support\Token;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class AuthenticateToken
{
    /**
     * Let the request through only with a valid Bearer token.
     */
    public function handle(Request $request, Closure $next): Response
    {
        $claims = Token::verify($request->bearerToken() ?? '');

        if (! $claims) {
            return response()->json(['error' => 'unauthorized'], 401);
        }

        $request->attributes->set('claims', $claims);

        return $next($request);
    }
}
