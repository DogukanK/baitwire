using System.Security.Cryptography;
using System.Text;

record Member(int Id, string Email, string PwHash, string Team, bool IsAdmin);
record Checkin(int Id, int MemberId, string Day, string Body);

// Members and check-ins, kept in memory (there is no database) and seeded
// when the app starts.
class Store
{
    private readonly Lock _lock = new();
    private readonly List<Member> _members = [];
    private readonly List<Checkin> _checkins = [];

    // Seeds two teams so the lab has something to read. Members: a1/a2 on team
    // "alpha", b1 on team "beta". a1 is admin. Each posts one check-in for 2026-12-14.
    public Store()
    {
        AddMember("a1@alpha.test", "pw-a1", "alpha", isAdmin: true);
        AddMember("a2@alpha.test", "pw-a2", "alpha");
        AddMember("b1@beta.test", "pw-b1", "beta");
        AddCheckin(1, "2026-12-14", "shipped the export job");
        AddCheckin(2, "2026-12-14", "reviewing PRs");
        AddCheckin(3, "2026-12-14", "beta: on the migration");
    }

    public static string HashPassword(string password) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(password)));

    // False when the email is already taken.
    public bool AddMember(string email, string password, string team, bool isAdmin = false)
    {
        lock (_lock)
        {
            if (_members.Any(m => m.Email == email))
                return false;
            _members.Add(new Member(_members.Count + 1, email, HashPassword(password), team, isAdmin));
            return true;
        }
    }

    public Member? FindMember(string? email)
    {
        lock (_lock)
            return _members.FirstOrDefault(m => m.Email == email);
    }

    public void AddCheckin(int memberId, string day, string body)
    {
        lock (_lock)
            _checkins.Add(new Checkin(_checkins.Count + 1, memberId, day, body));
    }

    // A member's own check-ins, newest day first.
    public List<Checkin> CheckinsOf(int memberId)
    {
        lock (_lock)
            return _checkins.Where(c => c.MemberId == memberId)
                .OrderByDescending(c => c.Day, StringComparer.Ordinal).ToList();
    }

    // Every check-in the members of a team made on a day, with the member's email.
    public List<(string Email, string Body)> TeamDay(string team, string day)
    {
        lock (_lock)
            return (from c in _checkins
                    join m in _members on c.MemberId equals m.Id
                    where m.Team == team && c.Day == day
                    select (m.Email, c.Body)).ToList();
    }
}
