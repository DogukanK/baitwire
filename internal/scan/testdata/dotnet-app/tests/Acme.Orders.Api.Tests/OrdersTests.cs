public class OrdersTests {
    [HttpGet("/only-in-tests")]
    public void X() => Environment.GetEnvironmentVariable("TEST_ONLY_SETTING");
}
