package com.example.standup;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;

import org.springframework.stereotype.Component;

/** Members and check-ins, kept in memory (there is no database) and seeded when the app starts. */
@Component
class Store {

    record Member(int id, String email, String pwHash, String team, boolean admin) {}

    record Checkin(int id, int memberId, String day, String body) {}

    record TeamCheckin(String email, String body) {}

    private final List<Member> members = new ArrayList<>();
    private final List<Checkin> checkins = new ArrayList<>();

    // Seeds two teams so the lab has something to read. Members: a1/a2 on team
    // "alpha", b1 on team "beta". a1 is admin. Each posts one check-in for 2026-12-14.
    Store() {
        addMember("a1@alpha.test", "pw-a1", "alpha", true);
        addMember("a2@alpha.test", "pw-a2", "alpha", false);
        addMember("b1@beta.test", "pw-b1", "beta", false);
        addCheckin(1, "2026-12-14", "shipped the export job");
        addCheckin(2, "2026-12-14", "reviewing PRs");
        addCheckin(3, "2026-12-14", "beta: on the migration");
    }

    static String hashPassword(String password) {
        try {
            byte[] sum = MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sum);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has it
        }
    }

    /** False when the email is already taken. */
    synchronized boolean addMember(String email, String password, String team, boolean admin) {
        if (findMember(email) != null) {
            return false;
        }
        members.add(new Member(members.size() + 1, email, hashPassword(password), team, admin));
        return true;
    }

    synchronized Member findMember(String email) {
        return members.stream().filter(m -> m.email().equals(email)).findFirst().orElse(null);
    }

    synchronized void addCheckin(int memberId, String day, String body) {
        checkins.add(new Checkin(checkins.size() + 1, memberId, day, body));
    }

    /** A member's own check-ins, newest day first. */
    synchronized List<Checkin> checkinsOf(int memberId) {
        return checkins.stream()
                .filter(c -> c.memberId() == memberId)
                .sorted(Comparator.comparing(Checkin::day).reversed())
                .toList();
    }

    /** Every check-in the members of a team made on a day, with the member's email. */
    synchronized List<TeamCheckin> teamDay(String team, String day) {
        List<TeamCheckin> found = new ArrayList<>();
        for (Checkin c : checkins) {
            Member m = members.get(c.memberId() - 1);
            if (m.team().equals(team) && c.day().equals(day)) {
                found.add(new TeamCheckin(m.email(), c.body()));
            }
        }
        return found;
    }
}
