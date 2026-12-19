<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Checkin extends Model
{
    protected $fillable = ['member_id', 'day', 'body'];

    public function member(): BelongsTo
    {
        return $this->belongsTo(Member::class);
    }
}
