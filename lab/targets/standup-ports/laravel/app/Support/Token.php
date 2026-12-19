<?php

namespace App\Support;

class Token
{
    /**
     * Sign a payload: base64url(json) + "." + base64url(HMAC-SHA256).
     */
    public static function sign(array $payload): string
    {
        $raw = self::encode(json_encode($payload));

        return $raw.'.'.self::mac($raw);
    }

    /**
     * Return the payload of a valid, unexpired token, or null.
     */
    public static function verify(string $token): ?array
    {
        $parts = explode('.', $token);

        if (count($parts) !== 2 || ! hash_equals(self::mac($parts[0]), $parts[1])) {
            return null;
        }

        $payload = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true);

        if (! is_array($payload) || ($payload['exp'] ?? 0) < time()) {
            return null;
        }

        return $payload;
    }

    protected static function mac(string $raw): string
    {
        return self::encode(hash_hmac('sha256', $raw, config('standup.jwt_secret'), true));
    }

    protected static function encode(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
