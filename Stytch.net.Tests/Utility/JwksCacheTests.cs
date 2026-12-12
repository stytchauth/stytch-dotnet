using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Stytch.net.Clients;
using Stytch.net.Models;

namespace Stytch.net.Tests.Utility;

public class JwksCacheTests
{
    private static string BuildJwksJson(params RsaSecurityKey[] keys)
    {
        var jwks = keys.Select(key =>
        {
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
            return new
            {
                kty = jwk.Kty,
                kid = jwk.Kid,
                alg = "RS256",
                use = "sig",
                n = jwk.N,
                e = jwk.E
            };
        }).ToArray();

        return System.Text.Json.JsonSerializer.Serialize(new
        {
            keys = jwks
        });
    }

    private static string CreateM2MJwt(string projectId, RSA rsa, string keyId, string subject = "m2m-client-1")
    {
        var now = DateTimeOffset.UtcNow;
        var payload = new JObject
        {
            ["iss"] = $"stytch.com/{projectId}",
            ["aud"] = new JArray(projectId),
            ["sub"] = subject,
            ["scope"] = "read:users",
            ["iat"] = now.ToUnixTimeSeconds(),
            ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString()
        };

        var header = new JObject
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["kid"] = keyId
        };

        var headerSegment = Base64UrlEncoder.Encode(header.ToString(Formatting.None));
        var payloadSegment = Base64UrlEncoder.Encode(payload.ToString(Formatting.None));
        var signingInput = Encoding.UTF8.GetBytes($"{headerSegment}.{payloadSegment}");
        var signature = rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{headerSegment}.{payloadSegment}.{Base64UrlEncoder.Encode(signature)}";
    }

    [Fact]
    public async Task AuthenticateJwtLocal_CachesJwksIndependentlyPerUrlWithoutThrashing()
    {
        const string projectA = "project-test-jwks-iso-aaaa-111111111111";
        const string projectB = "project-test-jwks-iso-bbbb-222222222222";

        using var rsaA = RSA.Create(2048);
        using var rsaB = RSA.Create(2048);
        var keyA = new RsaSecurityKey(rsaA)
        {
            KeyId = "kid-a"
        };
        var keyB = new RsaSecurityKey(rsaB)
        {
            KeyId = "kid-b"
        };

        var jwksA = BuildJwksJson(keyA);
        var jwksB = BuildJwksJson(keyB);

        var handlerA = new CountingJwksHandler(() => jwksA);
        var handlerB = new CountingJwksHandler(() => jwksB);

        using var httpA = new HttpClient(handlerA)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var httpB = new HttpClient(handlerB)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };

        using var clientA = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectA,
            ProjectSecret = "secret-a",
            HttpClient = httpA
        });
        using var clientB = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectB,
            ProjectSecret = "secret-b",
            HttpClient = httpB
        });

        var jwtA = CreateM2MJwt(projectA, rsaA, "kid-a", "m2m-a");
        var jwtB = CreateM2MJwt(projectB, rsaB, "kid-b", "m2m-b");

        // Alternating calls must not evict each other's JWKS cache.
        var resA1 = await clientA.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtA));
        var resB1 = await clientB.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtB));
        var resA2 = await clientA.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtA));
        var resB2 = await clientB.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtB));

        Assert.Equal("m2m-a", resA1.ClientId);
        Assert.Equal("m2m-b", resB1.ClientId);
        Assert.Equal("m2m-a", resA2.ClientId);
        Assert.Equal("m2m-b", resB2.ClientId);

        // Concurrent calls across both projects must remain isolated and not re-fetch.
        var tasks = Enumerable.Range(0, 20).Select(i =>
            i % 2 == 0
                ? clientA.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtA))
                : clientB.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwtB)));
        await Task.WhenAll(tasks);

        Assert.Equal(1, handlerA.FetchCount);
        Assert.Equal(1, handlerB.FetchCount);
    }

    [Fact]
    public async Task AuthenticateJwtLocal_RefreshesJwksOnKeyRotationRespectingCooldownBoundary()
    {
        const string projectId = "project-test-jwks-rot-333333333333";

        using var rsa1 = RSA.Create(2048);
        using var rsa2 = RSA.Create(2048);
        var key1 = new RsaSecurityKey(rsa1)
        {
            KeyId = "kid-rot-1"
        };
        var key2 = new RsaSecurityKey(rsa2)
        {
            KeyId = "kid-rot-2"
        };

        var currentJwks = BuildJwksJson(key1);
        var handler = new CountingJwksHandler(() => currentJwks);
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var client = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectId,
            ProjectSecret = "secret",
            HttpClient = http
        });

        var jwt1 = CreateM2MJwt(projectId, rsa1, "kid-rot-1");
        var jwt2 = CreateM2MJwt(projectId, rsa2, "kid-rot-2");

        var currentTime = new DateTime(2026, 12, 7, 14, 0, 0, DateTimeKind.Utc);
        var savedNow = Stytch.net.Utility.JwksUtcNowProvider;
        try
        {
            Stytch.net.Utility.JwksUtcNowProvider = () => currentTime;

            var r1 = await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt1));
            Assert.Equal("m2m-client-1", r1.ClientId);
            Assert.Equal(1, handler.FetchCount);

            // Server rotates JWKS to include kid-rot-2.
            currentJwks = BuildJwksJson(key1, key2);

            // At 29 seconds (inside 30s cooldown), key miss must NOT hit the network.
            currentTime = currentTime.AddSeconds(29);
            await Assert.ThrowsAsync<SecurityTokenSignatureKeyNotFoundException>(() =>
                client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt2)));
            Assert.Equal(1, handler.FetchCount);

            // At exact 30-second boundary, key miss triggers a single refresh and succeeds.
            currentTime = currentTime.AddSeconds(1);
            var r2 = await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt2));
            Assert.Equal("m2m-client-1", r2.ClientId);
            Assert.Equal(2, handler.FetchCount);
        }
        finally
        {
            Stytch.net.Utility.JwksUtcNowProvider = savedNow;
        }
    }

    [Fact]
    public async Task AuthenticateJwtLocal_ThrottlesUnknownKidFloodWithinCooldown()
    {
        const string projectId = "project-test-jwks-flood-444444444444";

        using var rsa = RSA.Create(2048);
        using var attackerRsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa)
        {
            KeyId = "kid-known"
        };
        var jwks = BuildJwksJson(key);
        var handler = new CountingJwksHandler(() => jwks);
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var client = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectId,
            ProjectSecret = "secret",
            HttpClient = http
        });

        var currentTime = new DateTime(2026, 12, 7, 15, 0, 0, DateTimeKind.Utc);
        var savedNow = Stytch.net.Utility.JwksUtcNowProvider;
        try
        {
            Stytch.net.Utility.JwksUtcNowProvider = () => currentTime;

            var validJwt = CreateM2MJwt(projectId, rsa, "kid-known");
            await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(validJwt));
            Assert.Equal(1, handler.FetchCount);

            // Flood of 20 unknown kids signed with an attacker key within 30s cooldown triggers 0 extra HTTP fetches.
            currentTime = currentTime.AddSeconds(5);
            var floodTasks = Enumerable.Range(0, 20).Select(async i =>
            {
                var bogusJwt = CreateM2MJwt(projectId, attackerRsa, $"bogus-kid-{i}");
                await Assert.ThrowsAsync<SecurityTokenSignatureKeyNotFoundException>(() =>
                    client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(bogusJwt)));
            });
            await Task.WhenAll(floodTasks);

            Assert.Equal(1, handler.FetchCount);
        }
        finally
        {
            Stytch.net.Utility.JwksUtcNowProvider = savedNow;
        }
    }

    [Fact]
    public async Task AuthenticateJwtLocal_DoesNotRefreshJwksOnTamperedSignatureWithKnownKid()
    {
        const string projectId = "project-test-jwks-tamper-555555555555";

        using var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa)
        {
            KeyId = "kid-tamper"
        };
        var jwks = BuildJwksJson(key);
        var handler = new CountingJwksHandler(() => jwks);
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var client = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectId,
            ProjectSecret = "secret",
            HttpClient = http
        });

        var currentTime = new DateTime(2026, 12, 7, 16, 0, 0, DateTimeKind.Utc);
        var savedNow = Stytch.net.Utility.JwksUtcNowProvider;
        try
        {
            Stytch.net.Utility.JwksUtcNowProvider = () => currentTime;

            var validJwt = CreateM2MJwt(projectId, rsa, "kid-tamper");
            await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(validJwt));
            Assert.Equal(1, handler.FetchCount);

            // Even past cooldown, bad signature for a known kid must NOT trigger a JWKS re-fetch.
            currentTime = currentTime.AddMinutes(5);
            await Assert.ThrowsAsync<SecurityTokenInvalidSignatureException>(() =>
                client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest($"{validJwt}tampered")));
            Assert.Equal(1, handler.FetchCount);
        }
        finally
        {
            Stytch.net.Utility.JwksUtcNowProvider = savedNow;
        }
    }

    [Fact]
    public async Task AuthenticateJwtLocal_RefreshesJwksAfter15MinuteTtlExpires()
    {
        const string projectId = "project-test-jwks-ttl-666666666666";

        using var rsa = RSA.Create(2048);
        var key = new RsaSecurityKey(rsa)
        {
            KeyId = "kid-ttl"
        };
        var jwks = BuildJwksJson(key);
        var handler = new CountingJwksHandler(() => jwks);
        using var http = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var client = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = projectId,
            ProjectSecret = "secret",
            HttpClient = http
        });

        var validJwt = CreateM2MJwt(projectId, rsa, "kid-ttl");
        var currentTime = new DateTime(2026, 12, 7, 17, 0, 0, DateTimeKind.Utc);
        var savedNow = Stytch.net.Utility.JwksUtcNowProvider;
        try
        {
            Stytch.net.Utility.JwksUtcNowProvider = () => currentTime;

            await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(validJwt));
            Assert.Equal(1, handler.FetchCount);

            currentTime = currentTime.AddMinutes(15);
            await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(validJwt));
            Assert.Equal(1, handler.FetchCount);

            currentTime = currentTime.AddSeconds(1);
            await client.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(validJwt));
            Assert.Equal(2, handler.FetchCount);
        }
        finally
        {
            Stytch.net.Utility.JwksUtcNowProvider = savedNow;
        }
    }

    private class CountingJwksHandler : HttpMessageHandler
    {
        private readonly Func<string> _jwksFactory;
        private int _fetchCount;
        public int FetchCount => Volatile.Read(ref _fetchCount);

        public CountingJwksHandler(Func<string> jwksFactory)
        {
            _jwksFactory = jwksFactory;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _fetchCount);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_jwksFactory(), Encoding.UTF8, "application/json")
            });
        }
    }
}
