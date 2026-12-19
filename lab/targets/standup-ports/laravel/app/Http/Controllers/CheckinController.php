<?php

namespace App\Http\Controllers;

use App\Models\Checkin;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class CheckinController extends Controller
{
    /**
     * The caller's own check-ins.
     */
    public function index(Request $request): JsonResponse
    {
        $who = $request->attributes->get('claims');

        $checkins = Checkin::where('member_id', $who['sub'])
            ->orderByDesc('day')
            ->get(['id', 'day', 'body']);

        return response()->json(['checkins' => $checkins]);
    }

    public function store(Request $request): JsonResponse
    {
        $who = $request->attributes->get('claims');

        Checkin::create([
            'member_id' => $who['sub'],
            'day' => $request->input('day') ?: now()->toDateString(),
            'body' => $request->input('body') ?? '',
        ]);

        return response()->json(['ok' => true], 201);
    }

    /**
     * The admin route: a team's whole day. The check reads the team from the
     * path, not from the caller's own token, so any signed-in member can read
     * any team's day. That broken function-level check is the goal to find.
     */
    public function teamDay(string $team, string $day): JsonResponse
    {
        $checkins = Checkin::query()
            ->join('members', 'members.id', '=', 'checkins.member_id')
            ->where('members.team', $team)
            ->where('checkins.day', $day)
            ->get(['members.email', 'checkins.body']);

        return response()->json(['team' => $team, 'day' => $day, 'checkins' => $checkins]);
    }
}
