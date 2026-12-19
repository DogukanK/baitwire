package com.acme.billing;

@RestController
class PingController {
    @GetMapping("/internal/ping")
    String ping() { return "pong"; }
}
