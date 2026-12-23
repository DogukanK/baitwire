package com.example.standup;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Standup — a tiny team check-in API. Each member posts a daily update to
 * their team; an admin can read a team's whole day. Spring Boot with an
 * in-memory store seeded at start. A sample target with one broken access
 * check to find. Not a product.
 */
@SpringBootApplication
public class StandupApplication {

    public static void main(String[] args) {
        SpringApplication.run(StandupApplication.class, args);
    }
}
