using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using Stytch.net.Clients;
using Stytch.net.Models;

namespace Stytch.net.Tests.Clients;

public class SharedHttpClientTests
{
    private const string JwksBody = @"{""keys"": []}";

    private static string Basic(string projectId, string secret) =>
        Convert.ToBase64String(Encoding.ASCII.GetBytes($"{projectId}:{secret}"));

    private static ClientConfig Config(string projectId, string secret, HttpClient httpClient, string? environment = null) =>
        new ClientConfig
        {
            ProjectId = projectId,
            ProjectSecret = secret,
            HttpClient = httpClient,
            FraudHttpClient = httpClient,
            Environment = environment,
        };

    [Fact]
    public void ProvidedHttpClient_IsNotModified()
    {
        var recorder = new RecordingHandler();
        using var shared = new HttpClient(recorder);

        using var client = new Stytch.net.Clients.ConsumerClient(Config("project-test-one", "secret-one", shared));
        using var b2bClient = new Stytch.net.Clients.B2BClient(Config("project-test-two", "secret-two", shared));

        Assert.Null(shared.BaseAddress);
        Assert.Null(shared.DefaultRequestHeaders.Authorization);
        Assert.Empty(shared.DefaultRequestHeaders.UserAgent);
    }

    [Fact]
    public async Task ClientsSharingAnHttpClient_EachSendTheirOwnCredentials()
    {
        var recorder = new RecordingHandler();
        using var shared = new HttpClient(recorder);

        using var first = new Stytch.net.Clients.ConsumerClient(Config("project-test-one", "secret-one", shared));
        using var second = new Stytch.net.Clients.B2BClient(Config("project-test-two", "secret-two", shared));

        await first.Sessions.GetJWKS(new SessionsGetJWKSRequest("project-test-one"));
        await second.Sessions.GetJWKS(new B2BSessionsGetJWKSRequest("project-test-two"));
        await first.Sessions.GetJWKS(new SessionsGetJWKSRequest("project-test-one"));

        Assert.Equal(3, recorder.Requests.Count);
        Assert.Equal(Basic("project-test-one", "secret-one"), recorder.Requests[0].Authorization?.Parameter);
        Assert.Equal(Basic("project-test-two", "secret-two"), recorder.Requests[1].Authorization?.Parameter);
        Assert.Equal(Basic("project-test-one", "secret-one"), recorder.Requests[2].Authorization?.Parameter);
    }

    [Fact]
    public async Task ProvidedHttpClient_OtherRequestsCarryNoStytchHeaders()
    {
        var recorder = new RecordingHandler();
        using var shared = new HttpClient(recorder);

        using var client = new Stytch.net.Clients.ConsumerClient(Config("project-test-one", "secret-one", shared));
        await client.Sessions.GetJWKS(new SessionsGetJWKSRequest("project-test-one"));

        await shared.GetAsync("https://example.com/other");

        var other = recorder.Requests.Last();
        Assert.Equal("example.com", other.Uri.Host);
        Assert.Null(other.Authorization);
        Assert.DoesNotContain(other.UserAgent, ua => ua.Contains("stytch-dotnet"));
    }

    [Fact]
    public async Task ProvidedHttpClientWithBaseAddress_RequestsGoToConfiguredEnvironment()
    {
        var recorder = new RecordingHandler();
        using var shared = new HttpClient(recorder) { BaseAddress = new Uri("https://example.com/") };

        using var client = new Stytch.net.Clients.ConsumerClient(Config("project-test-one", "secret-one", shared, "https://test.stytch.com"));
        await client.Sessions.GetJWKS(new SessionsGetJWKSRequest("project-test-one"));

        Assert.Equal(new Uri("https://example.com/"), shared.BaseAddress);
        var request = Assert.Single(recorder.Requests);
        Assert.Equal("test.stytch.com", request.Uri.Host);
        Assert.Equal("/v1/sessions/jwks/project-test-one", request.Uri.AbsolutePath);
    }

    [Fact]
    public async Task ProvidedHttpClientWithAuthorization_StytchRequestsUseProjectCredentials()
    {
        var recorder = new RecordingHandler();
        using var shared = new HttpClient(recorder);
        shared.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "other-service-token");

        using var client = new Stytch.net.Clients.ConsumerClient(Config("project-test-one", "secret-one", shared));
        await client.Sessions.GetJWKS(new SessionsGetJWKSRequest("project-test-one"));

        var request = Assert.Single(recorder.Requests);
        Assert.Equal("Basic", request.Authorization?.Scheme);
        Assert.Equal(Basic("project-test-one", "secret-one"), request.Authorization?.Parameter);
        Assert.Equal("Bearer", shared.DefaultRequestHeaders.Authorization.Scheme);
    }

    private record RecordedRequest(Uri Uri, AuthenticationHeaderValue? Authorization, List<string> UserAgent);

    private class RecordingHandler : HttpMessageHandler
    {
        public List<RecordedRequest> Requests { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(new RecordedRequest(
                request.RequestUri!,
                request.Headers.Authorization,
                request.Headers.UserAgent.Select(p => p.ToString()).ToList()));

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JwksBody, Encoding.UTF8, "application/json"),
            });
        }
    }
}
