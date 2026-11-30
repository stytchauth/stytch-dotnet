using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Stytch.net.Clients;
using Stytch.net.Exceptions;
using Stytch.net.Models;

namespace Stytch.net.Tests.Clients;

public class M2MLocalTokenTests : IDisposable
{
    private const string ProjectId = "project-test-22222222-2222-2222-2222-222222222222";
    // Utility caches the JWKS statically, so every test must sign with the same key.
    private static readonly RSA _rsa = RSA.Create(2048);
    private readonly HttpClient _httpClient;
    private readonly Stytch.net.Clients.ConsumerClient _client;

    public M2MLocalTokenTests()
    {
        var key = new RsaSecurityKey(_rsa) { KeyId = "test-key" };
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
        var jwks = $"{{\"keys\":[{System.Text.Json.JsonSerializer.Serialize(new { kty = jwk.Kty, kid = jwk.Kid, alg = "RS256", use = "sig", n = jwk.N, e = jwk.E })}]}}";

        _httpClient = new HttpClient(new StubHandler(jwks)) { BaseAddress = new Uri("https://test.stytch.com") };
        _client = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = ProjectId,
            ProjectSecret = "secret",
            HttpClient = _httpClient,
        });
    }

    public void Dispose()
    {
        _client.Dispose();
        _httpClient.Dispose();
    }

    private string CreateJwt(Dictionary<string, object> claims)
    {
        var handler = new JwtSecurityTokenHandler();
        var token = handler.CreateToken(new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(new[] { new Claim(JwtRegisteredClaimNames.Sub, "m2m-client-test") }),
            Expires = DateTime.UtcNow.AddHours(1),
            Issuer = $"stytch.com/{ProjectId}",
            Audience = ProjectId,
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(_rsa) { KeyId = "test-key" }, SecurityAlgorithms.RsaSha256),
            Claims = claims,
        });
        return handler.WriteToken(token);
    }

    [Fact]
    public async Task AuthenticateToken_AcceptsM2MToken()
    {
        var jwt = CreateJwt(new Dictionary<string, object> { ["scope"] = "read:users write:members" });

        var res = await _client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt));

        Assert.Equal("m2m-client-test", res.ClientId);
        Assert.Equal(new List<string> { "read:users", "write:members" }, res.Scopes);
    }

    [Fact]
    public async Task AuthenticateToken_RejectsSessionJwtWithScopeClaim()
    {
        var jwt = CreateJwt(new Dictionary<string, object>
        {
            ["scope"] = "read:users",
            ["https://stytch.com/session"] = new Dictionary<string, object> { ["id"] = "session-test-123" },
        });

        await Assert.ThrowsAsync<StytchInvalidM2MTokenException>(() =>
            _client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt)));
    }

    private class StubHandler : HttpMessageHandler
    {
        private readonly string _jwks;

        public StubHandler(string jwks)
        {
            _jwks = jwks;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_jwks, Encoding.UTF8, "application/json"),
            });
        }
    }
}
