using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Stytch.net.Clients;
using Stytch.net.Exceptions;
using Stytch.net.Models;

namespace Stytch.net.Tests.Utility;

public class RbacPolicyCacheTests
{
    private static readonly RSA s_rsa = RSA.Create(2048);
    private static readonly RsaSecurityKey s_signingKey = new RsaSecurityKey(s_rsa)
    {
        KeyId = "rbac-cache-test-key"
    };
    private static readonly string s_jwksJson = BuildJwksJson(s_signingKey);

    private static string BuildJwksJson(RsaSecurityKey key)
    {
        var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(key);
        var serialized = System.Text.Json.JsonSerializer.Serialize(new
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

    private static string CreateB2BJwt(string projectId, string organizationId, string[] roles)
    {
        var now = DateTimeOffset.UtcNow;
        var payload = new JObject
        {
            ["iss"] = $"stytch.com/{projectId}",
            ["aud"] = new JArray(projectId),
            ["sub"] = "member-test-123",
            ["iat"] = now.ToUnixTimeSeconds(),
            ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString(),
            [Stytch.net.Utility.SessionClaimKey] = new JObject
            {
                ["id"] = "member-session-test-1",
                ["started_at"] = "2026-01-01T00:00:00Z",
                ["last_accessed_at"] = "2026-01-01T00:00:00Z",
                ["expires_at"] = "2026-01-02T00:00:00Z",
                ["authentication_factors"] = new JArray(),
                ["roles"] = new JArray(roles)
            },
            [Stytch.net.Utility.OrganizationClaimKey] = new JObject
            {
                ["organization_id"] = organizationId,
                ["slug"] = "acme"
            }
        };

        var header = new JObject
        {
            ["alg"] = "RS256",
            ["typ"] = "JWT",
            ["kid"] = s_signingKey.KeyId
        };

        var headerSegment = Base64UrlEncoder.Encode(header.ToString(Formatting.None));
        var payloadSegment = Base64UrlEncoder.Encode(payload.ToString(Formatting.None));
        var signingInput = Encoding.UTF8.GetBytes($"{headerSegment}.{payloadSegment}");
        var signature = s_rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return $"{headerSegment}.{payloadSegment}.{Base64UrlEncoder.Encode(signature)}";
    }

    private static B2BRBACPolicy CreateB2BPolicy(bool allowDeleteBilling)
    {
        var permissions = allowDeleteBilling
            ? new List<B2BRBACPolicyRolePermission>
            {
                new B2BRBACPolicyRolePermission
                {
                    ResourceId = "billing",
                    Actions = new List<string> { "delete" }
                }
            }
            : new List<B2BRBACPolicyRolePermission>();

        return new B2BRBACPolicy
        {
            Roles = new List<B2BRBACPolicyRole>
            {
                new B2BRBACPolicyRole
                {
                    RoleId = "custom_role",
                    Permissions = permissions
                }
            }
        };
    }

    private static RBACPolicy CreateConsumerPolicy(bool allowDeleteBilling)
    {
        var permissions = allowDeleteBilling
            ? new List<RBACPolicyRolePermission>
            {
                new RBACPolicyRolePermission
                {
                    ResourceId = "billing",
                    Actions = new List<string> { "delete" }
                }
            }
            : new List<RBACPolicyRolePermission>();

        return new RBACPolicy
        {
            Roles = new List<RBACPolicyRole>
            {
                new RBACPolicyRole
                {
                    RoleId = "custom_role",
                    Permissions = permissions
                }
            }
        };
    }

    [Fact]
    public async Task B2BAuthorizeRbacRoles_IsolatesPoliciesAcrossDistinctGetters()
    {
        var getterA = new MockB2BPolicyGetter(() => CreateB2BPolicy(allowDeleteBilling: true));
        var getterB = new MockB2BPolicyGetter(() => CreateB2BPolicy(allowDeleteBilling: false));
        var authParams = new AuthorizationParams
        {
            ResourceID = "billing",
            Action = "delete",
            Roles = new List<string> { "custom_role" }
        };

        var authorizedA = await Stytch.net.Utility.AuthorizeRbacRoles(getterA, authParams);
        var authorizedB = await Stytch.net.Utility.AuthorizeRbacRoles(getterB, authParams);

        Assert.True(authorizedA);
        Assert.False(authorizedB);
        Assert.Equal(1, getterA.CallCount);
        Assert.Equal(1, getterB.CallCount);
    }

    [Fact]
    public async Task ConsumerAuthorizeRbacRoles_IsolatesPoliciesAcrossDistinctGetters()
    {
        var getterA = new MockConsumerPolicyGetter(() => CreateConsumerPolicy(allowDeleteBilling: true));
        var getterB = new MockConsumerPolicyGetter(() => CreateConsumerPolicy(allowDeleteBilling: false));
        var authParams = new AuthorizationParams
        {
            ResourceID = "billing",
            Action = "delete",
            Roles = new List<string> { "custom_role" }
        };

        var authorizedA = await Stytch.net.Utility.AuthorizeRbacRoles(getterA, authParams);
        var authorizedB = await Stytch.net.Utility.AuthorizeRbacRoles(getterB, authParams);

        Assert.True(authorizedA);
        Assert.False(authorizedB);
        Assert.Equal(1, getterA.CallCount);
        Assert.Equal(1, getterB.CallCount);
    }

    [Fact]
    public async Task B2BClient_AuthenticateJwtLocal_IsolatesRbacPoliciesAcrossDifferentProjects()
    {
        const string projectA = "project-test-rbac-iso-aaaa-111111111111";
        const string projectB = "project-test-rbac-iso-bbbb-222222222222";
        const string orgId = "organization-test-123";

        using var httpA = new HttpClient(new StubStytchHandler(s_jwksJson, () => CreateB2BPolicy(allowDeleteBilling: true)))
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };
        using var httpB = new HttpClient(new StubStytchHandler(s_jwksJson, () => CreateB2BPolicy(allowDeleteBilling: false)))
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };

        using var clientA = new Stytch.net.Clients.B2BClient(new ClientConfig
        {
            ProjectId = projectA,
            ProjectSecret = "secret-a",
            HttpClient = httpA
        });
        using var clientB = new Stytch.net.Clients.B2BClient(new ClientConfig
        {
            ProjectId = projectB,
            ProjectSecret = "secret-b",
            HttpClient = httpB
        });

        var jwtA = CreateB2BJwt(projectA, orgId, new[] { "custom_role" });
        var jwtB = CreateB2BJwt(projectB, orgId, new[] { "custom_role" });

        var check = new B2BSessionsAuthorizationCheck
        {
            OrganizationId = orgId,
            ResourceId = "billing",
            Action = "delete"
        };

        var sessionA = await clientA.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwtA)
        {
            AuthorizationCheck = check
        });
        Assert.Equal(orgId, sessionA.OrganizationId);

        await Assert.ThrowsAsync<StytchInvalidPermissionsException>(() =>
            clientB.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwtB)
            {
                AuthorizationCheck = check
            }));
    }

    [Fact]
    public async Task B2BClient_AuthenticateJwtLocal_SharesCacheAndRefreshesAfterScopedClientDisposed()
    {
        const string projectId = "project-test-rbac-scoped-333333333333";
        const string orgId = "organization-test-123";

        var currentTime = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        var allowDelete = true;
        var handler = new StubStytchHandler(s_jwksJson, () => CreateB2BPolicy(allowDelete));
        using var sharedHttp = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://test.stytch.com")
        };

        var jwt = CreateB2BJwt(projectId, orgId, new[] { "custom_role" });
        var check = new B2BSessionsAuthorizationCheck
        {
            OrganizationId = orgId,
            ResourceId = "billing",
            Action = "delete"
        };

        var savedNow = Stytch.net.Utility.RbacUtcNowProvider;
        try
        {
            Stytch.net.Utility.RbacUtcNowProvider = () => currentTime;

            // Request 1: scoped client populates cache and is immediately disposed.
            using (var client1 = new Stytch.net.Clients.B2BClient(new ClientConfig
            {
                ProjectId = projectId,
                ProjectSecret = "secret",
                HttpClient = sharedHttp
            }))
            {
                var session1 = await client1.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwt)
                {
                    AuthorizationCheck = check
                });
                Assert.Equal(orgId, session1.OrganizationId);
            }
            Assert.Equal(1, handler.PolicyRequestCount);

            // Request 2 (within 5-minute TTL): new scoped client reuses cache without extra HTTP call.
            currentTime = currentTime.AddMinutes(4);
            using (var client2 = new Stytch.net.Clients.B2BClient(new ClientConfig
            {
                ProjectId = projectId,
                ProjectSecret = "secret",
                HttpClient = sharedHttp
            }))
            {
                var session2 = await client2.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwt)
                {
                    AuthorizationCheck = check
                });
                Assert.Equal(orgId, session2.OrganizationId);
            }
            Assert.Equal(1, handler.PolicyRequestCount);

            // Policy permission is revoked on server and 5-minute TTL elapses; new live client refreshes.
            allowDelete = false;
            currentTime = currentTime.AddMinutes(2);
            using (var client3 = new Stytch.net.Clients.B2BClient(new ClientConfig
            {
                ProjectId = projectId,
                ProjectSecret = "secret",
                HttpClient = sharedHttp
            }))
            {
                await Assert.ThrowsAsync<StytchInvalidPermissionsException>(() =>
                    client3.Sessions.AuthenticateJwtLocal(new B2BAuthenticateJwtLocalRequest(jwt)
                    {
                        AuthorizationCheck = check
                    }));
            }
            Assert.Equal(2, handler.PolicyRequestCount);
        }
        finally
        {
            Stytch.net.Utility.RbacUtcNowProvider = savedNow;
        }
    }

    [Fact]
    public async Task B2BAuthorizeRbacRoles_CachesPerGetterUntilTtlExpires()
    {
        var currentTime = new DateTime(2026, 12, 7, 13, 0, 0, DateTimeKind.Utc);
        var allowDelete = true;
        var getter = new MockB2BPolicyGetter(() => CreateB2BPolicy(allowDelete));
        var authParams = new AuthorizationParams
        {
            ResourceID = "billing",
            Action = "delete",
            Roles = new List<string> { "custom_role" }
        };

        var savedNow = Stytch.net.Utility.RbacUtcNowProvider;
        try
        {
            Stytch.net.Utility.RbacUtcNowProvider = () => currentTime;

            Assert.True(await Stytch.net.Utility.AuthorizeRbacRoles(getter, authParams));
            Assert.Equal(1, getter.CallCount);

            allowDelete = false;
            currentTime = currentTime.AddMinutes(4);
            Assert.True(await Stytch.net.Utility.AuthorizeRbacRoles(getter, authParams));
            Assert.Equal(1, getter.CallCount);

            currentTime = currentTime.AddMinutes(1);
            Assert.False(await Stytch.net.Utility.AuthorizeRbacRoles(getter, authParams));
            Assert.Equal(2, getter.CallCount);
        }
        finally
        {
            Stytch.net.Utility.RbacUtcNowProvider = savedNow;
        }
    }

    private class MockB2BPolicyGetter : Stytch.net.Utility.IB2BPolicyGetter
    {
        private readonly Func<B2BRBACPolicy> _factory;
        public int CallCount { get; private set; }

        public MockB2BPolicyGetter(Func<B2BRBACPolicy> factory)
        {
            _factory = factory;
        }

        public Task<B2BRBACPolicyResponse> Policy(B2BRBACPolicyRequest request)
        {
            CallCount++;
            return Task.FromResult(new B2BRBACPolicyResponse
            {
                Policy = _factory()
            });
        }
    }

    private class MockConsumerPolicyGetter : Stytch.net.Utility.IPolicyGetter
    {
        private readonly Func<RBACPolicy> _factory;
        public int CallCount { get; private set; }

        public MockConsumerPolicyGetter(Func<RBACPolicy> factory)
        {
            _factory = factory;
        }

        public Task<RBACPolicyResponse> Policy(RBACPolicyRequest request)
        {
            CallCount++;
            return Task.FromResult(new RBACPolicyResponse
            {
                Policy = _factory()
            });
        }
    }

    private class StubStytchHandler : HttpMessageHandler
    {
        private readonly string _jwksJson;
        private readonly Func<B2BRBACPolicy> _policyFactory;
        public int PolicyRequestCount { get; private set; }

        public StubStytchHandler(string jwksJson, Func<B2BRBACPolicy> policyFactory)
        {
            _jwksJson = jwksJson;
            _policyFactory = policyFactory;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            if (path.Contains("/jwks/"))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(_jwksJson, Encoding.UTF8, "application/json")
                });
            }

            if (path.EndsWith("/rbac/policy", StringComparison.Ordinal))
            {
                PolicyRequestCount++;
                var body = JsonConvert.SerializeObject(new B2BRBACPolicyResponse
                {
                    RequestId = "req-1",
                    StatusCode = 200,
                    Policy = _policyFactory()
                });
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json")
                });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
