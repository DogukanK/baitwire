package com.acme.clinic;

@RestController
@RequestMapping("/api/owners")
public class OwnerController {
    @GetMapping("/{id}")
    public Owner get(@PathVariable Long id) { return null; }
}
