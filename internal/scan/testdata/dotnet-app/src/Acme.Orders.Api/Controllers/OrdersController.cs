namespace Acme.Orders.Api.Controllers;

/// <summary>Orders. [Route("not-a-prefix")] in a comment.</summary>
[ApiController]
[Route("api/v1/[controller]")]
public sealed class OrdersController(IConfiguration config) : ControllerBase
{
    private readonly string hook = config["Payments:WebhookSecret"]!;
    private readonly string flags = Environment.GetEnvironmentVariable("FEATURE_FLAGS_TOKEN")!;

    [HttpGet]
    public IActionResult List() => Ok();

    [HttpGet("{id:int}", Name = "GetOrder")]
    public IActionResult Get(int id) => Ok();

    [HttpPost("{id}/refund")]
    public IActionResult Refund(int id) => Ok();

    [HttpGet("/internal/ping")]
    public IActionResult Ping() => Ok();

    [HttpGet("files/{**path}")]
    public IActionResult File(string path) => Ok();
}
