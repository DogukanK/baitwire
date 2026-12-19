package com.acme.billing;

import org.springframework.web.bind.annotation.*;

/**
 * This class handles invoices. @RequestMapping("/not-a-prefix") in a comment.
 */
@RestController
@RequestMapping("/v1/invoices")
public class InvoiceController {
    private final String webhookSecret = System.getenv("BILLING_WEBHOOK_SECRET");

    @Value("${INVOICE_SIGNING_KEY}")
    private String signingKey;

    @GetMapping
    public List<Invoice> list() { return List.of(); }

    @GetMapping("/{id}")
    public Invoice get(@PathVariable long id) { return null; }

    @PostMapping(value = "/{id}/refund", consumes = "application/json")
    public void refund(@PathVariable long id) {}

    @DeleteMapping(path = {"/{id}"})
    public void delete(@PathVariable long id) {}

    @GetMapping("/files/**")
    public byte[] file() { return null; }
}
