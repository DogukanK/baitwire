<?php

namespace Database\Seeders;

use App\Models\Member;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    /**
     * Seed two teams so the lab has something to read: a1 (admin) and a2 on
     * team "alpha", b1 on team "beta", each with one check-in for 2026-12-14.
     */
    public function run(): void
    {
        $members = [
            ['a1@alpha.test', 'pw-a1', 'alpha', true, 'shipped the export job'],
            ['a2@alpha.test', 'pw-a2', 'alpha', false, 'reviewing PRs'],
            ['b1@beta.test', 'pw-b1', 'beta', false, 'beta: on the migration'],
        ];

        foreach ($members as [$email, $password, $team, $admin, $body]) {
            $member = new Member(['email' => $email, 'password' => $password, 'team' => $team]);
            $member->is_admin = $admin;
            $member->save();

            $member->checkins()->create(['day' => '2026-12-14', 'body' => $body]);
        }
    }
}
