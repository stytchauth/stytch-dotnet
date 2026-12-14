using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.IdentityModel.Tokens;
using Stytch.net.Clients;
using Stytch.net.Exceptions;
using Stytch.net.Models;
using StytchConsumerClient = Stytch.net.Clients.ConsumerClient;

namespace Stytch.net.Tests.Utility;

// Utility caches one JWKS URL in static state, so these tests must not run alongside other JWKS users.
[CollectionDefinition(nameof(JwksCacheCollection), DisableParallelization = true)]
public class JwksCacheCollection
{
}

[Collection(nameof(JwksCacheCollection))]
public class MlDsaJwtTests
{
    private const string MlDsa44 = "ML-DSA-44";
    private const string RS256 = "RS256";
    private const string RsaKid = "jwk-test-rsa-22222222-2222-2222-2222-222222222222";
    private const string AkpKid = "jwk-test-akp-33333333-3333-3333-3333-333333333333";
    private const string ClientId = "m2m-client-test-55555555-5555-5555-5555-555555555555";

    private static readonly JsonElement Fixture = JsonDocument.Parse(
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "mldsa44_fixtures.json"))).RootElement;

    private static readonly string ProjectId = Fixture.GetProperty("project_id").GetString()!;
    private static readonly string JwksJson = Fixture.GetProperty("jwks").GetRawText();

    private static readonly Dictionary<string, Type[]> ExpectedFailures = new()
    {
        ["expired"] = new[] { typeof(SecurityTokenExpiredException) },
        ["bad_signature"] = new[] { typeof(SecurityTokenInvalidSignatureException) },
        ["bad_claims"] = new[] { typeof(SecurityTokenInvalidAudienceException), typeof(SecurityTokenInvalidIssuerException) },
        ["unknown_kid"] = new[] { typeof(SecurityTokenSignatureKeyNotFoundException) },
        ["reject"] = new[] { typeof(SecurityTokenSignatureKeyNotFoundException) },
    };

    public static IEnumerable<object[]> FixtureTokens() =>
        Fixture.GetProperty("tokens").EnumerateObject().Select(t => new object[] { t.Name });

    [Fact]
    public void RequiredMlDsaSupportIsPresent()
    {
        if (Environment.GetEnvironmentVariable("STYTCH_TEST_REQUIRE_MLDSA") == "1")
        {
            Assert.True(MLDsa.IsSupported, "STYTCH_TEST_REQUIRE_MLDSA=1 but MLDsa.IsSupported is false on this runtime.");
        }
    }

    [Theory]
    [MemberData(nameof(FixtureTokens))]
    public async Task FixtureToken_GivesExpectedOutcome(string name)
    {
        var entry = Fixture.GetProperty("tokens").GetProperty(name);
        var token = entry.GetProperty("token").GetString()!;
        var expect = entry.GetProperty("expect").GetString()!;
        var handler = new JwksHandler(JwksJson);
        using var client = NewClient(handler);

        var authenticate = () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token));

        if (HeaderAlg(token) == MlDsa44 && !MLDsa.IsSupported)
        {
            await Assert.ThrowsAsync<StytchMLDSAUnsupportedException>(authenticate);
            Assert.Equal(0, handler.Requests);
            return;
        }

        if (expect == "ok")
        {
            var res = await authenticate();
            Assert.Equal(ClientId, res.ClientId);
            Assert.Equal(new[] { "read:users", "write:users" }, res.Scopes);
            return;
        }

        var ex = await Assert.ThrowsAnyAsync<Exception>(authenticate);
        Assert.Contains(ex.GetType(), ExpectedFailures[expect]);
    }

    public static IEnumerable<object[]> ClaimCases()
    {
        foreach (var alg in new[] { RS256, MlDsa44 })
        {
            foreach (var name in ClaimTable.Keys)
            {
                yield return new object[] { alg, name };
            }
        }
    }

    private record ClaimCase(Action<Dictionary<string, object>> Mutate, Type? Expected, string? CustomBaseUrl = null);

    private static readonly Dictionary<string, ClaimCase> ClaimTable = new()
    {
        ["valid"] = new(_ => { }, null),
        ["aud_as_string"] = new(c => c["aud"] = ProjectId, null),
        ["expired_beyond_skew"] = new(c => c["exp"] = Now(-120), typeof(SecurityTokenExpiredException)),
        ["expired_within_skew"] = new(c => c["exp"] = Now(-30), null),
        ["not_yet_valid"] = new(c => c["nbf"] = Now(120), typeof(SecurityTokenNotYetValidException)),
        ["missing_exp"] = new(c => c.Remove("exp"), typeof(SecurityTokenNoExpirationException)),
        ["wrong_iss"] = new(c => c["iss"] = "stytch.com/project-test-other", typeof(SecurityTokenInvalidIssuerException)),
        ["custom_domain_iss"] = new(c => c["iss"] = "https://login.example.com", null, "https://login.example.com/"),
        ["wrong_aud"] = new(c => c["aud"] = new[] { "project-test-other" }, typeof(SecurityTokenInvalidAudienceException)),
    };

    [Theory]
    [MemberData(nameof(ClaimCases))]
    public async Task ClaimChecks_AreTheSameForBothAlgorithms(string alg, string caseName)
    {
        var claimCase = ClaimTable[caseName];
        var claims = DefaultClaims();
        claimCase.Mutate(claims);
        var token = Sign(alg, alg == RS256 ? RsaKid : AkpKid, claims);
        using var client = NewClient(new JwksHandler(JwksJson), claimCase.CustomBaseUrl);

        var authenticate = () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token));

        if (alg == MlDsa44 && !MLDsa.IsSupported)
        {
            await Assert.ThrowsAsync<StytchMLDSAUnsupportedException>(authenticate);
            return;
        }

        if (claimCase.Expected == null)
        {
            var res = await authenticate();
            Assert.Equal(ClientId, res.ClientId);
            return;
        }

        var ex = await Assert.ThrowsAnyAsync<Exception>(authenticate);
        Assert.Equal(claimCase.Expected, ex.GetType());
    }

    [Fact]
    public async Task UnusableAkpKeys_AreIgnored()
    {
        var jwks = JsonNode.Parse(JwksJson)!;
        var keys = jwks["keys"]!.AsArray();
        keys.Insert(0, new JsonObject { ["kty"] = "AKP", ["alg"] = MlDsa44, ["kid"] = "jwk-test-bad-b64", ["pub"] = "%%%" });
        keys.Insert(0, new JsonObject { ["kty"] = "AKP", ["alg"] = MlDsa44, ["kid"] = "jwk-test-short", ["pub"] = "AAAA" });
        keys.Insert(0, new JsonObject { ["kty"] = "AKP", ["alg"] = "ML-DSA-65", ["kid"] = "jwk-test-65", ["pub"] = "AAAA" });
        var token = Fixture.GetProperty("tokens").GetProperty("valid_mldsa").GetProperty("token").GetString()!;
        using var client = NewClient(new JwksHandler(jwks.ToJsonString()));

        var authenticate = () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token));

        if (!MLDsa.IsSupported)
        {
            await Assert.ThrowsAsync<StytchMLDSAUnsupportedException>(authenticate);
            return;
        }

        Assert.Equal(ClientId, (await authenticate()).ClientId);
    }

    [Fact]
    public async Task RS256_TamperedSignature_IsInvalidSignature()
    {
        var token = Sign(RS256, RsaKid, DefaultClaims()) + "garbage";
        using var client = NewClient(new JwksHandler(JwksJson));

        await Assert.ThrowsAsync<SecurityTokenInvalidSignatureException>(
            () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token)));
    }

    [Fact]
    public async Task RS256_UnknownKid_IsRejected()
    {
        var token = Sign(RS256, "jwk-test-missing", DefaultClaims());
        using var client = NewClient(new JwksHandler(JwksJson));

        await Assert.ThrowsAsync<SecurityTokenSignatureKeyNotFoundException>(
            () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token)));
    }

    [Fact]
    public async Task OtherAlgorithm_IsRejected()
    {
        var token = Sign("RS512", RsaKid, DefaultClaims());
        using var client = NewClient(new JwksHandler(JwksJson));

        await Assert.ThrowsAnyAsync<SecurityTokenException>(
            () => client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(token)));
    }

    private static long Now(int offsetSeconds) => DateTimeOffset.UtcNow.AddSeconds(offsetSeconds).ToUnixTimeSeconds();

    private static Dictionary<string, object> DefaultClaims() => new()
    {
        ["iss"] = $"stytch.com/{ProjectId}",
        ["aud"] = new[] { ProjectId },
        ["sub"] = ClientId,
        ["scope"] = "read:users write:users",
        ["iat"] = Now(-300),
        ["nbf"] = Now(-300),
        ["exp"] = Now(3600),
    };

    private static string Sign(string alg, string kid, Dictionary<string, object> claims)
    {
        var header = new Dictionary<string, string> { ["alg"] = alg, ["kid"] = kid, ["typ"] = "JWT" };
        var signingInput = Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(header)) + "." +
                           Base64UrlEncoder.Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var data = Encoding.ASCII.GetBytes(signingInput);
        return signingInput + "." + Base64UrlEncoder.Encode(SignatureFor(alg, data));
    }

    private static byte[] SignatureFor(string alg, byte[] data)
    {
        var privateKeys = Fixture.GetProperty("private_keys");
        switch (alg)
        {
            case MlDsa44:
                if (!MLDsa.IsSupported)
                {
                    return new byte[2420];
                }

                var seed = Base64UrlEncoder.DecodeBytes(privateKeys.GetProperty("mldsa44_seed_b64url").GetString());
                using (var mldsa = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa44, seed))
                {
                    return mldsa.SignData(data);
                }
            default:
                using (var rsa = RSA.Create())
                {
                    rsa.ImportFromPem(privateKeys.GetProperty("rsa_pkcs8_pem").GetString());
                    var hash = alg == RS256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512;
                    return rsa.SignData(data, hash, RSASignaturePadding.Pkcs1);
                }
        }
    }

    private static string HeaderAlg(string token) =>
        JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[0])).RootElement.GetProperty("alg").GetString()!;

    private static StytchConsumerClient NewClient(JwksHandler handler, string? customBaseUrl = null) =>
        new(new ClientConfig
        {
            ProjectId = ProjectId,
            ProjectSecret = "secret-test",
            // A fresh host per client keeps the static JWKS cache from serving another test's keys.
            Environment = $"https://{Guid.NewGuid():N}.jwks.test",
            CustomBaseUrl = customBaseUrl,
            HttpClient = new HttpClient(handler),
        });

    private class JwksHandler : HttpMessageHandler
    {
        private readonly string _body;

        public JwksHandler(string body) => _body = body;

        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_body, Encoding.UTF8, "application/json"),
            });
        }
    }
}
