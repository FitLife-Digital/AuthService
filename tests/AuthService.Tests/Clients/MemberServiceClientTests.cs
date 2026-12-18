using AuthService.Clients;
using System.Net;

namespace AuthService.Tests.Clients;

// HTTP client tests: MemberServiceClient against a stub message handler,
// covering the synchronous AuthService -> MemberService call.
[TestClass]
public class MemberServiceClientTests
{
    private sealed class StubHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public HttpRequestMessage? Request { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            return Task.FromResult(new HttpResponseMessage(status));
        }
    }

    private static (MemberServiceClient client, StubHandler handler) Create(HttpStatusCode status)
    {
        var handler = new StubHandler(status);
        return (new MemberServiceClient(new HttpClient(handler) { BaseAddress = new Uri("http://memberservice/") }), handler);
    }

    [TestMethod]
    public async Task MemberExists_Ok_ShouldReturnTrue()
    {
        var (client, _) = Create(HttpStatusCode.OK);

        Assert.IsTrue(await client.MemberExistsAsync("507f1f77bcf86cd799439011", "token"));
    }

    [TestMethod]
    public async Task MemberExists_NotFound_ShouldReturnFalse()
    {
        var (client, _) = Create(HttpStatusCode.NotFound);

        Assert.IsFalse(await client.MemberExistsAsync("507f1f77bcf86cd799439011", "token"));
    }

    [TestMethod]
    [DataRow(HttpStatusCode.InternalServerError)]
    [DataRow(HttpStatusCode.Unauthorized)]
    [DataRow(HttpStatusCode.ServiceUnavailable)]
    public async Task MemberExists_ErrorStatus_ShouldThrow(HttpStatusCode status)
    {
        var (client, _) = Create(status);

        await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.MemberExistsAsync("507f1f77bcf86cd799439011", "token"));
    }

    [TestMethod]
    public async Task MemberExists_ShouldCallMemberEndpointWithGet()
    {
        var (client, handler) = Create(HttpStatusCode.OK);

        await client.MemberExistsAsync("507f1f77bcf86cd799439011", "token");

        Assert.AreEqual(HttpMethod.Get, handler.Request!.Method);
        Assert.AreEqual("http://memberservice/api/members/507f1f77bcf86cd799439011", handler.Request.RequestUri!.ToString());
    }

    [TestMethod]
    public async Task MemberExists_ShouldForwardAdminTokenAsBearer()
    {
        var (client, handler) = Create(HttpStatusCode.OK);

        await client.MemberExistsAsync("507f1f77bcf86cd799439011", "admin-jwt");

        Assert.AreEqual("Bearer", handler.Request!.Headers.Authorization!.Scheme);
        Assert.AreEqual("admin-jwt", handler.Request.Headers.Authorization.Parameter);
    }
}
