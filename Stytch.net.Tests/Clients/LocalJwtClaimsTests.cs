using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json.Linq;
using Stytch.net.Clients;
using Stytch.net.Models;

namespace Stytch.net.Tests.Clients;

public class LocalJwtClaimsTests : IDisposable
{
    private const string ProjectId = "project-test-local-jwt-claims-11111111-1111-1111-1111-111111111111";
    private static readonly RSA s_rsa = RSA.Create(2048);
    private static readonly RsaSecurityKey s_signingKey = new RsaSecurityKey(s_rsa)
    {
        KeyId = "local-jwt-claims-key"
    };
    private static readonly string s_jwksJson = BuildJwksJson(s_signingKey);

    private readonly HttpClient _httpClient;
    private readonly Stytch.net.Clients.ConsumerClient _consumerClient;
    private readonly Stytch.net.Clients.B2BClient _b2bClient;

    public LocalJwtClaimsTests()
    {
        _httpClient = new HttpClient(new StubJwksHandler(s_jwksJson))
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };

        _consumerClient = new Stytch.net.Clients.ConsumerClient(new ClientConfig
        {
            ProjectId = ProjectId,
            ProjectSecret = "secret-test-example",
            HttpClient = _httpClient
        });

        _b2bClient = new Stytch.net.Clients.B2BClient(new ClientConfig
        {
            ProjectId = ProjectId,
            ProjectSecret = "secret-test-example",
            HttpClient = _httpClient
        });
    }

    public void Dispose()
    {
        _consumerClient.Dispose();
        _b2bClient.Dispose();
        _httpClient.Dispose();
    }

    private static string BuildJwksJson(RsaSecurityKey key)
    {
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
        var serialized = JsonSerializer.Serialize(new
        {
            kty = jwk.Kty,
            kid = jwk.Kid,
            alg = "RS256",
            use = "sig",
            n = jwk.N,
            e = jwk.E
        });
        return $"{{\"keys\":[{serialized}]}}";
    }

    private static string CreateSignedJwt(string? subject, Dictionary<string, object>? customClaims = null)
    {
        var now = DateTimeOffset.UtcNow;
        var payload = new JObject
        {
            ["iss"] = $"stytch.com/{ProjectId}",
            ["aud"] = new JArray(ProjectId),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString()
        };

        if (subject != null)
        {
            payload["sub"] = subject;
        }

        if (customClaims != null)
        {
            foreach (var kv in customClaims)
            {
                payload[kv.Key] = kv.Value == null ? JValue.CreateNull() : JToken.FromObject(kv.Value);
            }
        }

        var header = new JObject
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["kid"] = s_signingKey.KeyId
        };

        var headerSegment = Base64UrlEncoder.Encode(header.ToString(Newtonsoft.Json.Formatting.None));
        var payloadSegment = Base64UrlEncoder.Encode(payload.ToString(Newtonsoft.Json.Formatting.None));
        var signingInput = Encoding.UTF8.GetBytes($"{headerSegment}.{payloadSegment}");
        var signature = s_rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var signatureSegment = Base64UrlEncoder.Encode(signature);

        return $"{headerSegment}.{payloadSegment}.{signatureSegment}";
    }

    private static Dictionary<string, object> CreateSessionClaim(string sessionId, string[]? roles = null)
    {
        var session = new Dictionary<string, object>
        {
            ["id"] = sessionId,
            ["started_at"] = "2026-01-01T00:00:00Z",
            ["last_accessed_at"] = "2026-01-01T00:00:00Z",
            ["expires_at"] = "2026-01-02T00:00:00Z",
            ["authentication_factors"] = Array.Empty<object>()
        };

        if (roles != null)
        {
            session["roles"] = roles;
        }

        return session;
    }

    private static Dictionary<string, object> CreateOrganizationClaim()
    {
        return new Dictionary<string, object>
        {
            ["organization_id"] = "organization-test-123",
            ["slug"] = "acme-corp"
        };
    }

    [Fact]
    public async Task AuthenticateJwtLocal_UsesSubWhenDefaultInboundClaimTypeMapIsCleared()
    {
        var savedMap = new Dictionary<string, string>(JwtSecurityTokenHandler.DefaultInboundClaimTypeMap);
        var savedDefaultFlag = JwtSecurityTokenHandler.DefaultMapInboundClaims;
        try
        {
            JwtSecurityTokenHandler.DefaultInboundClaimTypeMap.Clear();

            var jwtWithName = CreateSignedJwt("user-attacker-111", new Dictionary<string, object>
            {
                [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-1"),
                ["name"] = "user-victim-admin"
            });

            var jwtWithoutName = CreateSignedJwt("user-legit-222", new Dictionary<string, object>
            {
                [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-2")
            });

            var s1 = await _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(jwtWithName));
            var s2 = await _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(jwtWithoutName));

            Assert.Equal("user-attacker-111", s1.UserId);
            Assert.Equal("user-legit-222", s2.UserId);
        }
        finally
        {
            JwtSecurityTokenHandler.DefaultInboundClaimTypeMap.Clear();
            foreach (var kv in savedMap)
            {
                JwtSecurityTokenHandler.DefaultInboundClaimTypeMap[kv.Key] = kv.Value;
            }
            JwtSecurityTokenHandler.DefaultMapInboundClaims = savedDefaultFlag;
        }
    }

    [Fact]
    public async Task AuthenticateJwtLocal_DoesNotCollideSubWithNameIdCustomClaim()
    {
        var jwt = CreateSignedJwt("user-real-111", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-3"),
            ["nameid"] = "custom-nameid-value"
        });

        var session = await _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(jwt));

        Assert.Equal("user-real-111", session.UserId);
        var customClaims = Assert.IsType<JObject>(session.CustomClaims);
        Assert.Equal("custom-nameid-value", customClaims["nameid"]?.ToString());
    }

    [Fact]
    public async Task AuthenticateJwtLocal_PreservesRawCustomClaimNamesWithoutWsFedMapping()
    {
        var b2bJwt = CreateSignedJwt("member-test-123", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("member-session-test-1", new[] { "stytch_member" }),
            [Stytch.net.Utility.OrganizationClaimKey] = CreateOrganizationClaim(),
            ["email"] = "alice@acme.com",
            ["role"] = "super_editor",
            ["given_name"] = "Alice"
        });

        var session = await _b2bClient.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(b2bJwt));

        var customClaims = Assert.IsType<JObject>(session.CustomClaims);
        Assert.Equal("alice@acme.com", customClaims["email"]?.ToString());
        Assert.Equal("super_editor", customClaims["role"]?.ToString());
        Assert.Equal("Alice", customClaims["given_name"]?.ToString());
        Assert.Null(customClaims[ClaimTypes.Email]);
        Assert.Null(customClaims[ClaimTypes.Role]);

        var m2mJwt = CreateSignedJwt("m2m-client-123", new Dictionary<string, object>
        {
            ["scope"] = "read:users",
            ["email"] = "svc@acme.com",
            ["role"] = "worker"
        });

        var m2mRes = await _consumerClient.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(m2mJwt));
        Assert.Equal("m2m-client-123", m2mRes.ClientId);
        Assert.Equal("svc@acme.com", m2mRes.CustomClaims["email"]);
        Assert.Equal("worker", m2mRes.CustomClaims["role"]);
        Assert.False(m2mRes.CustomClaims.ContainsKey(ClaimTypes.Email));
    }

    [Fact]
    public async Task AuthenticateJwtLocal_RejectsJwtWithMissingOrEmptySub()
    {
        var missingSubJwt = CreateSignedJwt(null, new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-4"),
            ["name"] = "should-never-be-subject"
        });

        var emptySubJwt = CreateSignedJwt(string.Empty, new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-5"),
            ["name"] = "should-never-be-subject"
        });

        await Assert.ThrowsAsync<SecurityTokenException>(() =>
            _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(missingSubJwt)));

        await Assert.ThrowsAsync<SecurityTokenException>(() =>
            _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(emptySubJwt)));
    }

    [Fact]
    public async Task B2BAuthenticateJwtLocal_PreservesNestedObjectsArraysAndNullCustomClaims()
    {
        var jwt = CreateSignedJwt("member-test-456", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("member-session-test-2", new[] { "stytch_admin" }),
            [Stytch.net.Utility.OrganizationClaimKey] = CreateOrganizationClaim(),
            ["nested_obj"] = new Dictionary<string, object>
            {
                ["tier"] = "enterprise",
                ["limit"] = 100,
                ["flags"] = new Dictionary<string, object>
                {
                    ["beta"] = true
                }
            },
            ["items"] = new[]
            {
                new Dictionary<string, object>
                {
                    ["id"] = 1,
                    ["active"] = true
                },
                new Dictionary<string, object>
                {
                    ["id"] = 2,
                    ["active"] = false
                }
            },
            ["single_item_array"] = new[] { "only_one" },
            ["empty_array"] = Array.Empty<string>(),
            ["nullable_claim"] = null!,
            ["simple_str"] = "hello"
        });

        var session = await _b2bClient.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwt));

        var customClaims = Assert.IsType<JObject>(session.CustomClaims);
        Assert.Null(customClaims["sub"]);
        Assert.Null(customClaims[Stytch.net.Utility.SessionClaimKey]);
        Assert.Null(customClaims[Stytch.net.Utility.OrganizationClaimKey]);

        var nestedObj = Assert.IsType<JObject>(customClaims["nested_obj"]);
        Assert.Equal("enterprise", nestedObj["tier"]?.Value<string>());
        Assert.Equal(100, nestedObj["limit"]?.Value<int>());
        Assert.True(nestedObj["flags"]?["beta"]?.Value<bool>());

        var items = Assert.IsType<JArray>(customClaims["items"]);
        Assert.Equal(2, items.Count);
        Assert.Equal(1, items[0]["id"]?.Value<int>());
        Assert.True(items[0]["active"]?.Value<bool>());
        Assert.Equal(2, items[1]["id"]?.Value<int>());
        Assert.False(items[1]["active"]?.Value<bool>());

        var singleArray = Assert.IsType<JArray>(customClaims["single_item_array"]);
        Assert.Single(singleArray);
        Assert.Equal("only_one", singleArray[0].Value<string>());

        var emptyArray = Assert.IsType<JArray>(customClaims["empty_array"]);
        Assert.Empty(emptyArray);

        Assert.Equal(JTokenType.Null, customClaims["nullable_claim"]?.Type);
        Assert.Equal("hello", customClaims["simple_str"]?.Value<string>());
    }

    [Fact]
    public async Task B2BAuthenticateJwtLocal_ReturnsNullCustomClaimsWhenNonePresent()
    {
        var jwt = CreateSignedJwt("member-test-789", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("member-session-test-3", new[] { "stytch_member" }),
            [Stytch.net.Utility.OrganizationClaimKey] = CreateOrganizationClaim()
        });

        var session = await _b2bClient.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwt));

        Assert.Null(session.CustomClaims);
    }

    [Fact]
    public async Task M2MAuthenticateToken_ContinuesReturningJsonElementsForComplexClaims()
    {
        var jwt = CreateSignedJwt("m2m-client-complex", new Dictionary<string, object>
        {
            ["scope"] = "read:users",
            ["metadata"] = new Dictionary<string, object>
            {
                ["env"] = "prod"
            }
        });

        var res = await _consumerClient.M2M.AuthenticateToken(new M2MAuthenticateTokenRequest(jwt));

        Assert.True(res.CustomClaims.TryGetValue("metadata", out var metadata));
        var jsonEl = Assert.IsType<JsonElement>(metadata);
        Assert.Equal("prod", jsonEl.GetProperty("env").GetString());
    }

    [Fact]
    public async Task ConsumerAuthenticateJwtLocal_PreservesRolesAndCustomClaims()
    {
        var jwt = CreateSignedJwt("user-test-roles-1", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-roles-1", new[] { "admin", "editor" }),
            ["plan"] = "pro",
            ["nested"] = new Dictionary<string, object>
            {
                ["seats"] = 5
            },
            ["tags"] = new[] { "vip" },
            ["nullable_claim"] = null!
        });

        var session = await _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(jwt));

        Assert.Equal("user-test-roles-1", session.UserId);
        Assert.Equal(new List<string> { "admin", "editor" }, session.Roles);

        var customClaims = Assert.IsType<JObject>(session.CustomClaims);
        Assert.Equal("pro", customClaims["plan"]?.Value<string>());
        Assert.Equal(5, customClaims["nested"]?["seats"]?.Value<int>());
        var tags = Assert.IsType<JArray>(customClaims["tags"]);
        Assert.Single(tags);
        Assert.Equal("vip", tags[0].Value<string>());
        Assert.Equal(JTokenType.Null, customClaims["nullable_claim"]?.Type);
        Assert.Null(customClaims[Stytch.net.Utility.SessionClaimKey]);
    }

    [Fact]
    public async Task ConsumerAuthenticateJwtLocal_DefaultsRolesToEmptyListAndNullCustomClaimsWhenOmitted()
    {
        var jwt = CreateSignedJwt("user-test-roles-2", new Dictionary<string, object>
        {
            [Stytch.net.Utility.SessionClaimKey] = CreateSessionClaim("session-test-roles-2")
        });

        var session = await _consumerClient.Sessions.AuthenticateJwtLocal(new AuthenticateJwtLocalRequest(jwt));

        Assert.NotNull(session.Roles);
        Assert.Empty(session.Roles);
        Assert.Null(session.CustomClaims);
    }

    private class StubJwksHandler : HttpMessageHandler
    {
        private readonly string _jwksJson;

        public StubJwksHandler(string jwksJson)
        {
            _jwksJson = jwksJson;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(_jwksJson, Encoding.UTF8, "application/json")
            });
        }
    }
}
