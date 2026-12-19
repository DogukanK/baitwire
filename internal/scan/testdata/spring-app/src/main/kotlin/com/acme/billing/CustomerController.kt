package com.acme.billing

@RestController
@RequestMapping(path = ["/v1/customers"])
class CustomerController {
    @GetMapping("/{id}")
    fun get(@PathVariable id: Long): Customer? = null
}
