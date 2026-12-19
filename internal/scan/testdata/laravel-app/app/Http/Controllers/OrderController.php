<?php

namespace App\Http\Controllers;

class OrderController extends Controller
{
    public function refund(string $order)
    {
        return ['refunded' => $order];
    }
}
