using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using Stytch.net.Clients;
using Stytch.net.Models;

namespace Stytch.net
{
    public static class Utility
    {
        public const string SessionClaimKey = "https://stytch.com/session";
        public const string OrganizationClaimKey = "https://stytch.com/organization";

        public static string BuildQueryString(Dictionary<string, string> parameters)
        {
            var queryString = new List<string>();

            foreach (var param in parameters)
            {
                if (string.IsNullOrEmpty(param.Value))
                {
                    continue;
                }

                string encodedKey = Uri.EscapeDataString(param.Key);
                string encodedValue = Uri.EscapeDataString(param.Value);

                queryString.Add($"{encodedKey}={encodedValue}");
            }

            return string.Join("&", queryString);
        }

        private static JsonWebKeySet _cachedJwks;
        private static string _cachedJwksUrl;
        private static DateTime _jwksLastFetched;
        private static TimeSpan _jwksRefreshInterval = TimeSpan.FromMinutes(15);

        private static string[] _jwtClaimKeysToRemove =
        {
            "aud", "exp", "iat", "iss", "jti", "nbf", "sub",
            ClaimTypes.NameIdentifier,
        };

        public class AuthenticateJwtResult
        {
            public string Subject { get; set; }
            public Dictionary<string, object> CustomClaims { get; set; }
        }

        public class AuthenticateJwtParams
        {
            public string Jwt { get; set; }
            public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMinutes(1);
            public LifetimeValidator LifetimeValidator { get; set; }
        }

        public static async Task<AuthenticateJwtResult> AuthenticateJwtLocal(HttpClient client, ClientConfig config,
            AuthenticateJwtParams requestParams)
        {
            var jwks = await GetJwksFromUrl(client, config.JwksUri);

            // Build list of allowed issuers: default issuer and custom base URL (if provided)
            var allowedIssuers = new List<string> { $"stytch.com/{config.ProjectId}" };
            if (!string.IsNullOrEmpty(config.CustomBaseUrl))
            {
                // Remove trailing slash - our issuers will never have a trailing slash
                allowedIssuers.Add(config.CustomBaseUrl.TrimEnd('/'));
            }

            var validationParameters = new TokenValidationParameters
            {
                IssuerSigningKeys = jwks.Keys,
                ValidateIssuer = true,
                ValidIssuers = allowedIssuers,
                ValidateAudience = true,
                ValidAudience = config.ProjectId,
                ValidateLifetime = true,
                ValidAlgorithms = new[] { "RS256" },
                ClockSkew = requestParams.ClockSkew,
                LifetimeValidator = requestParams.LifetimeValidator
            };

            var tokenHandler = new JwtSecurityTokenHandler();
            var result = await tokenHandler.ValidateTokenAsync(requestParams.Jwt, validationParameters);
            if (!result.IsValid)
            {
                throw result.Exception;
            }

            var customClaims = new Dictionary<string, object>(result.Claims);

            foreach (var claim in _jwtClaimKeysToRemove)
            {
                customClaims.Remove(claim);
            }

            string subject = null;
            if (result.Claims.TryGetValue(ClaimTypes.NameIdentifier, out object subjectClaim))
            {
                subject = subjectClaim.ToString();
            }
            else if (result.Claims.TryGetValue("name", out object subClaim))
            {
                subject = subClaim.ToString();
            }

            return new AuthenticateJwtResult()
            {
                Subject = subject,
                CustomClaims = customClaims
            };
        }

        private static async Task<JsonWebKeySet> GetJwksFromUrl(HttpClient client, string jwksUrl)
        {
            if (_cachedJwks == null || _cachedJwksUrl != jwksUrl || DateTime.UtcNow - _jwksLastFetched > _jwksRefreshInterval)
            {
                string jwksJson = await client.GetStringAsync(jwksUrl);
                _cachedJwks = new JsonWebKeySet(jwksJson);
                _cachedJwksUrl = jwksUrl;
                _jwksLastFetched = DateTime.UtcNow;
            }

            return _cachedJwks;
        }

        internal interface IPolicyCacheKey
        {
            string CacheKey { get; }
        }

        internal static Func<DateTime> RbacUtcNowProvider = () => DateTime.UtcNow;

        private static readonly TimeSpan _rbacRefreshInterval = TimeSpan.FromMinutes(5);

        private static readonly RbacPolicyCache<IB2BPolicyGetter, B2BRbacPolicy> _b2bRbacCache =
            new RbacPolicyCache<IB2BPolicyGetter, B2BRbacPolicy>(
                async getter =>
                {
                    var policyRes = await getter.Policy(new B2BRBACPolicyRequest());
                    return new B2BRbacPolicy(policyRes.Policy);
                },
                _rbacRefreshInterval);

        private static readonly RbacPolicyCache<IPolicyGetter, RbacPolicy> _consumerRbacCache =
            new RbacPolicyCache<IPolicyGetter, RbacPolicy>(
                async getter =>
                {
                    var policyRes = await getter.Policy(new RBACPolicyRequest());
                    return new RbacPolicy(policyRes.Policy);
                },
                _rbacRefreshInterval);

        public interface IB2BPolicyGetter
        {
            Task<B2BRBACPolicyResponse> Policy(B2BRBACPolicyRequest request);
        }

        public static async Task<bool> AuthorizeRbacRoles(IB2BPolicyGetter policyGetter,
            AuthorizationParams authorizationParams)
        {
            var policy = await _b2bRbacCache.GetPolicyAsync(policyGetter);
            return policy.IsAuthorized(authorizationParams);
        }

        public interface IPolicyGetter
        {
            Task<RBACPolicyResponse> Policy(RBACPolicyRequest request);
        }

        public static async Task<bool> AuthorizeRbacRoles(IPolicyGetter policyGetter,
            AuthorizationParams authorizationParams)
        {
            var policy = await _consumerRbacCache.GetPolicyAsync(policyGetter);
            return policy.IsAuthorized(authorizationParams);
        }

        private sealed class RbacPolicyCache<TGetter, TPolicy>
            where TGetter : class
            where TPolicy : class
        {
            private sealed class CacheEntry
            {
                public TPolicy Policy;
                public long LastFetchedTicks;
                public TGetter LatestGetter;
                public readonly SemaphoreSlim Semaphore = new SemaphoreSlim(1, 1);
                public Timer RefreshTimer;
                public int RefreshInProgress;
            }

            private readonly Func<TGetter, Task<TPolicy>> _fetchPolicy;
            private readonly TimeSpan _refreshInterval;
            private readonly ConcurrentDictionary<string, CacheEntry> _keyedEntries =
                new ConcurrentDictionary<string, CacheEntry>(StringComparer.Ordinal);
            private readonly ConditionalWeakTable<TGetter, CacheEntry> _unkeyedEntries =
                new ConditionalWeakTable<TGetter, CacheEntry>();

            public RbacPolicyCache(Func<TGetter, Task<TPolicy>> fetchPolicy, TimeSpan refreshInterval)
            {
                _fetchPolicy = fetchPolicy;
                _refreshInterval = refreshInterval;
            }

            public async Task<TPolicy> GetPolicyAsync(TGetter policyGetter)
            {
                var keyed = policyGetter as IPolicyCacheKey;
                var entry = keyed != null
                    ? _keyedEntries.GetOrAdd(keyed.CacheKey, _ => new CacheEntry())
                    : _unkeyedEntries.GetValue(policyGetter, _ => new CacheEntry());

                Volatile.Write(ref entry.LatestGetter, policyGetter);

                var nowTicks = RbacUtcNowProvider().Ticks;
                var cached = Volatile.Read(ref entry.Policy);
                if (cached != null && !IsExpired(entry, nowTicks))
                {
                    return cached;
                }

                await entry.Semaphore.WaitAsync();
                try
                {
                    nowTicks = RbacUtcNowProvider().Ticks;
                    cached = Volatile.Read(ref entry.Policy);
                    if (cached != null && !IsExpired(entry, nowTicks))
                    {
                        return cached;
                    }

                    var fresh = await _fetchPolicy(policyGetter);
                    Volatile.Write(ref entry.Policy, fresh);
                    Interlocked.Exchange(ref entry.LastFetchedTicks, RbacUtcNowProvider().Ticks);

                    if (keyed != null)
                    {
                        EnsureBackgroundRefresh(entry);
                    }

                    return fresh;
                }
                finally
                {
                    entry.Semaphore.Release();
                }
            }

            private bool IsExpired(CacheEntry entry, long nowTicks)
            {
                var lastFetchedTicks = Interlocked.Read(ref entry.LastFetchedTicks);
                return nowTicks - lastFetchedTicks >= _refreshInterval.Ticks;
            }

            private void EnsureBackgroundRefresh(CacheEntry entry)
            {
                if (Volatile.Read(ref entry.RefreshTimer) != null)
                {
                    return;
                }

                var timer = new Timer(
                    RefreshBackgroundSync,
                    entry,
                    _refreshInterval,
                    _refreshInterval);

                if (Interlocked.CompareExchange(ref entry.RefreshTimer, timer, null) != null)
                {
                    timer.Dispose();
                }
            }

            private void RefreshBackgroundSync(object state)
            {
                var entry = (CacheEntry)state;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await RefreshBackgroundAsync(entry);
                    }
                    catch
                    {
                        // Silently handle exceptions in background refresh
                    }
                });
            }

            private async Task RefreshBackgroundAsync(CacheEntry entry)
            {
                var getter = Volatile.Read(ref entry.LatestGetter);
                if (getter == null || Interlocked.CompareExchange(ref entry.RefreshInProgress, 1, 0) != 0)
                {
                    return;
                }

                try
                {
                    var fresh = await _fetchPolicy(getter);

                    await entry.Semaphore.WaitAsync();
                    try
                    {
                        Volatile.Write(ref entry.Policy, fresh);
                        Interlocked.Exchange(ref entry.LastFetchedTicks, RbacUtcNowProvider().Ticks);
                    }
                    finally
                    {
                        entry.Semaphore.Release();
                    }
                }
                catch (ObjectDisposedException)
                {
                    // Stop background polling after a scoped client is disposed; next live call refreshes on TTL expiry.
                    var timer = Interlocked.Exchange(ref entry.RefreshTimer, null);
                    timer?.Dispose();
                }
                catch
                {
                    // Silently handle exceptions in background refresh
                }
                finally
                {
                    Volatile.Write(ref entry.RefreshInProgress, 0);
                }
            }
        }
    }
}
