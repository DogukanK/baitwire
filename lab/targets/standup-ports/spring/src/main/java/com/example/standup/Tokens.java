package com.example.standup;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/**
 * The token: base64url(JSON payload) + "." + base64url(HMAC-SHA256 of that
 * first part, keyed with JWT_SECRET).
 */
@Component
class Tokens {

    record Claims(int sub, String team, boolean admin, long exp) {}

    private static final Base64.Encoder BASE64 = Base64.getUrlEncoder().withoutPadding();

    private final JsonMapper json;
    private final SecretKeySpec key;
    private final long ttl;

    Tokens(JsonMapper json, @Value("${standup.jwt-secret}") String secret,
            @Value("${standup.token-ttl-seconds}") long ttl) {
        this.json = json;
        this.key = new SecretKeySpec(bytes(secret), "HmacSHA256");
        this.ttl = ttl;
    }

    String sign(Store.Member m) {
        Claims claims = new Claims(m.id(), m.team(), m.admin(), Instant.now().getEpochSecond() + ttl);
        String raw = BASE64.encodeToString(json.writeValueAsBytes(claims));
        return raw + "." + mac(raw);
    }

    /** Who an Authorization header speaks for, null when nobody. */
    Claims current(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return null;
        }
        String[] parts = authorization.substring(7).split("\\.", -1);
        if (parts.length != 2 || !MessageDigest.isEqual(bytes(parts[1]), bytes(mac(parts[0])))) {
            return null;
        }
        Claims claims = json.readValue(Base64.getUrlDecoder().decode(parts[0]), Claims.class);
        return claims.exp() < Instant.now().getEpochSecond() ? null : claims;
    }

    private String mac(String raw) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(key);
            return BASE64.encodeToString(mac.doFinal(bytes(raw)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e); // every JDK has it
        }
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
