var app = WebApplication.CreateBuilder(args).Build();
app.MapGet("/api/items/{id}", (int id) => id);
app.Run();
