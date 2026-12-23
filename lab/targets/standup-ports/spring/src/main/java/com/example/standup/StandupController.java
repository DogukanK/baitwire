package com.example.standup;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
class StandupController {

    record Index(String service, List<String> endpoints) {}

    record RegisterRequest(String email, String password, String team) {}

    record LoginRequest(String email, String password) {}

    record CheckinRequest(String day, String body) {}

    record OwnCheckin(int id, String day, String body) {}

    record TeamDay(String team, String day, List<Store.TeamCheckin> checkins) {}

    private final Store store;
    private final Tokens tokens;

    StandupController(Store store, Tokens tokens) {
        this.store = store;
        this.tokens = tokens;
    }

    @GetMapping("/")
    Index index() {
        return new Index("standup",
                List.of("/api/register", "/api/login", "/api/checkins", "/api/teams/<team>/day/<day>"));
    }

    @PostMapping("/api/register")
    ResponseEntity<?> register(@RequestBody(required = false) RegisterRequest in) {
        if (in == null || empty(in.email()) || empty(in.password()) || empty(in.team())) {
            return error(HttpStatus.BAD_REQUEST, "email, password and team are required");
        }
        if (!store.addMember(in.email(), in.password(), in.team(), false)) {
            return error(HttpStatus.CONFLICT, "that email is taken");
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("ok", true));
    }

    @PostMapping("/api/login")
    ResponseEntity<?> login(@RequestBody(required = false) LoginRequest in) {
        Store.Member member = in == null ? null : store.findMember(in.email());
        if (member == null || in.password() == null
                || !member.pwHash().equals(Store.hashPassword(in.password()))) {
            return error(HttpStatus.UNAUTHORIZED, "bad credentials");
        }
        return ResponseEntity.ok(Map.of("token", tokens.sign(member)));
    }

    @GetMapping("/api/checkins")
    ResponseEntity<?> ownCheckins(@RequestHeader(name = "Authorization", required = false) String authorization) {
        Tokens.Claims who = tokens.current(authorization);
        if (who == null) {
            return unauthorized();
        }
        List<OwnCheckin> own = store.checkinsOf(who.sub()).stream()
                .map(c -> new OwnCheckin(c.id(), c.day(), c.body())).toList();
        return ResponseEntity.ok(Map.of("checkins", own));
    }

    @PostMapping("/api/checkins")
    ResponseEntity<?> postCheckin(@RequestHeader(name = "Authorization", required = false) String authorization,
            @RequestBody(required = false) CheckinRequest in) {
        Tokens.Claims who = tokens.current(authorization);
        if (who == null) {
            return unauthorized();
        }
        String day = in == null || empty(in.day()) ? LocalDate.now().toString() : in.day();
        String body = in == null || in.body() == null ? "" : in.body();
        store.addCheckin(who.sub(), day, body);
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("ok", true));
    }

    // The admin route: a team's whole day. The check reads the team from the
    // path, not from the caller's own token, so any signed-in member can read
    // any team's day. That broken function-level check is the goal to find.
    @GetMapping("/api/teams/{team}/day/{day}")
    ResponseEntity<?> teamDay(@RequestHeader(name = "Authorization", required = false) String authorization,
            @PathVariable String team, @PathVariable String day) {
        if (tokens.current(authorization) == null) {
            return unauthorized();
        }
        return ResponseEntity.ok(new TeamDay(team, day, store.teamDay(team, day)));
    }

    private static ResponseEntity<?> unauthorized() {
        return error(HttpStatus.UNAUTHORIZED, "unauthorized");
    }

    private static ResponseEntity<?> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("error", message));
    }

    private static boolean empty(String s) {
        return s == null || s.isEmpty();
    }
}
