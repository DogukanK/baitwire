package com.acme.billing;

class InvoiceControllerTest {
    @RestController
    static class Fake {
        @GetMapping("/only-in-tests")
        String x() { return System.getenv("TEST_ONLY_SETTING"); }
    }
}
