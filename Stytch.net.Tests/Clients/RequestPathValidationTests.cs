using System.Net;
using System.Text;
using Stytch.net.Clients;
using Stytch.net.Models;

namespace Stytch.net.Tests.Clients;

public class RequestPathValidationTests
{
    public static TheoryData<string> MalformedSegments => new()
    {
        "../x", "..", ".", "a/../b", "%2e%2e/x", "%2E%2E", "a%2Fb", "a?b=1", "a#b", "a\\b",
        "%252e%252e/x", "%25252e%25252e/x", "%25%32%65%25%32%65/x", "a%252Fb", "%2525252525252e",
    };

    public static TheoryData<string> MalformedIds => new()
    {
        "..", ".", "%2e%2e", "%252e%252e", "%25%32%65%25%32%65",
    };

    [Theory]
    [MemberData(nameof(MalformedSegments))]
    public void RejectsMalformedPaths(string segment)
    {
        Assert.Throws<ArgumentException>(() =>
            PathValidatingHandler.ValidatePath($"/v1/b2b/organizations/{segment}/members"));
    }

    [Theory]
    [InlineData("/v1/users/user-test-123")]
    [InlineData("/v1/b2b/organizations/organization-test-1/members/member-test-2")]
    [InlineData("/v1/users/a%20b/x.y")]
    [InlineData("/v1/users/a.b")]
    [InlineData("/v1/users/a%2Bb%40c")]
    [InlineData("/v1/sessions/jwks/project-test-123")]
    public void AllowsNormalPaths(string path)
    {
        PathValidatingHandler.ValidatePath(path);
    }

    [Fact]
    public void ValidatesOnlyThePathBeforeTheQuery()
    {
        Assert.Equal("/v1/users", PathValidatingHandler.ExtractPath("https://test.stytch.com:443/v1/users?q=..%2F#x"));
        Assert.Equal("/v1/users/..", PathValidatingHandler.ExtractPath("https://test.stytch.com:443/v1/users/..?q=1"));
        Assert.Equal("", PathValidatingHandler.ExtractPath("https://test.stytch.com"));
    }

    [Theory]
    [MemberData(nameof(MalformedIds))]
    public async Task UsersEndpointsRejectMalformedIdsWithoutSending(string userId)
    {
        var sent = 0;
        using var provided = CreateClient(new HttpClient(new StubHandler(_ => sent++)));
        using var owned = CreateClient(null);

        foreach (var client in new[] { provided, owned })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.Users.Delete(new UsersDeleteRequest(userId)));
            await Assert.ThrowsAsync<ArgumentException>(() => client.Users.Get(new UsersGetRequest(userId)));
        }
        Assert.Equal(0, sent);
    }

    [Fact]
    public async Task UsersEndpointsSendNormalIds()
    {
        var sent = 0;
        using var client = CreateClient(new HttpClient(new StubHandler(_ => sent++)));

        await client.Users.Delete(new UsersDeleteRequest("user-test-123"));
        await client.Users.Get(new UsersGetRequest("a.b"));
        Assert.Equal(2, sent);
    }

    [Fact]
    public async Task ProvidedHttpClientReceivesRequestWithItsHeaders()
    {
        HttpRequestMessage? captured = null;
        var inner = new HttpClient(new StubHandler(r => captured = r));
        inner.DefaultRequestHeaders.Add("X-Custom", "value");
        var client = CreateClient(inner);

        await client.Users.Delete(new UsersDeleteRequest("user-test-123"));
        client.Dispose();

        Assert.NotNull(captured);
        Assert.Equal(HttpMethod.Delete, captured!.Method);
        Assert.Equal("https://test.stytch.com/v1/users/user-test-123", captured.RequestUri!.AbsoluteUri);
        Assert.Contains("value", captured.Headers.GetValues("X-Custom"));
        Assert.Equal("Basic", captured.Headers.Authorization!.Scheme);
        Assert.NotNull(await inner.GetAsync("https://test.stytch.com/v1/ping"));
    }

    private static Stytch.net.Clients.ConsumerClient CreateClient(HttpClient? httpClient)
    {
        return new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = "project-test-example",
            ProjectSecret = "secret-test-example",
            HttpClient = httpClient,
        });
    }

    private class StubHandler : HttpMessageHandler
    {
        private readonly Action<HttpRequestMessage> _onSend;

        public StubHandler(Action<HttpRequestMessage> onSend)
        {
            _onSend = onSend;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            _onSend(request);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json"),
            });
        }
    }
}
