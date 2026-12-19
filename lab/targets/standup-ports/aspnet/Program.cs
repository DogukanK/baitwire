// Standup — a tiny team check-in API. Each member posts a daily update to
// their team; an admin can read a team's whole day. ASP.NET Core minimal API
// with an in-memory store seeded at start. A sample target with one broken
// access check to find. Not a product.
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);

// Settings, read from the environment.
var jwtSecret = builder.Configuration["JWT_SECRET"] ?? "dev-only-not-for-production";
var tokenTtl = builder.Configuration.GetValue("TOKEN_TTL_SECONDS", 86400);
var port = builder.Configuration.GetValue("PORT", 3107);

builder.WebHost.UseUrls($"http://*:{port}");
builder.Services.AddSingleton<Store>();

var app = builder.Build();

// The token: base64url(JSON payload) + "." + base64url(HMAC-SHA256 of that
// first part, keyed with JWT_SECRET).
string Mac(string raw) => Base64Url.EncodeToString(
    HMACSHA256.HashData(Encoding.UTF8.GetBytes(jwtSecret), Encoding.UTF8.GetBytes(raw)));

string Sign(TokenPayload payload)
{
    var raw = Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(payload, JsonSerializerOptions.Web));
    return $"{raw}.{Mac(raw)}";
}

TokenPayload? Verify(string token)
{
    var parts = token.Split('.');
    if (parts.Length != 2)
        return null;
    if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(parts[1]), Encoding.UTF8.GetBytes(Mac(parts[0]))))
        return null;
    var payload = JsonSerializer.Deserialize<TokenPayload>(Base64Url.DecodeFromChars(parts[0]), JsonSerializerOptions.Web);
    if (payload is null || payload.Exp < DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        return null;
    return payload;
}

TokenPayload? Current(HttpRequest request)
{
    var auth = request.Headers.Authorization.ToString();
    return auth.StartsWith("Bearer ", StringComparison.Ordinal) ? Verify(auth[7..]) : null;
}

IResult Unauthorized() => Results.Json(new { error = "unauthorized" }, statusCode: StatusCodes.Status401Unauthorized);

app.MapGet("/", () => Results.Ok(new
{
    service = "standup",
    endpoints = new[] { "/api/register", "/api/login", "/api/checkins", "/api/teams/<team>/day/<day>" }
}));

app.MapPost("/api/register", (RegisterRequest? body, Store store) =>
{
    if (string.IsNullOrEmpty(body?.Email) || string.IsNullOrEmpty(body.Password) || string.IsNullOrEmpty(body.Team))
        return Results.BadRequest(new { error = "email, password and team are required" });
    if (!store.AddMember(body.Email, body.Password, body.Team))
        return Results.Conflict(new { error = "that email is taken" });
    return Results.Json(new { ok = true }, statusCode: StatusCodes.Status201Created);
});

app.MapPost("/api/login", (LoginRequest? body, Store store) =>
{
    var member = store.FindMember(body?.Email);
    if (member is null || member.PwHash != Store.HashPassword(body?.Password ?? ""))
        return Results.Json(new { error = "bad credentials" }, statusCode: StatusCodes.Status401Unauthorized);
    var token = Sign(new TokenPayload(
        member.Id, member.Team, member.IsAdmin, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + tokenTtl));
    return Results.Ok(new { token });
});

app.MapGet("/api/checkins", (HttpRequest request, Store store) =>
{
    var who = Current(request);
    if (who is null)
        return Unauthorized();
    var checkins = store.CheckinsOf(who.Sub).Select(c => new { id = c.Id, day = c.Day, body = c.Body });
    return Results.Ok(new { checkins });
});

app.MapPost("/api/checkins", (CheckinRequest? body, HttpRequest request, Store store) =>
{
    var who = Current(request);
    if (who is null)
        return Unauthorized();
    var day = string.IsNullOrEmpty(body?.Day) ? DateOnly.FromDateTime(DateTime.Now).ToString("O") : body.Day;
    store.AddCheckin(who.Sub, day, body?.Body ?? "");
    return Results.Json(new { ok = true }, statusCode: StatusCodes.Status201Created);
});

// The admin route: a team's whole day. The check reads the team from the
// path, not from the caller's own token, so any signed-in member can read
// any team's day. That broken function-level check is the goal to find.
app.MapGet("/api/teams/{team}/day/{day}", (string team, string day, HttpRequest request, Store store) =>
{
    var who = Current(request);
    if (who is null)
        return Unauthorized();
    var checkins = store.TeamDay(team, day).Select(c => new { email = c.Email, body = c.Body });
    return Results.Ok(new { team, day, checkins });
});

app.Run();

record RegisterRequest(string? Email, string? Password, string? Team);
record LoginRequest(string? Email, string? Password);
record CheckinRequest(string? Day, string? Body);
record TokenPayload(int Sub, string Team, bool Admin, long Exp);
