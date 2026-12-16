using System;
using System.Threading;
using System.Threading.Tasks;
using Stytch.net.Models;

namespace Stytch.net
{
    /// <summary>
    /// Caches the B2B RBAC policy for a single Stytch project and refreshes it in the background.
    /// Create one per client; each instance only ever fetches through its own policy getter.
    /// </summary>
    public class B2BRbacPolicyCache
    {
        private static readonly TimeSpan DefaultRefreshInterval = TimeSpan.FromMinutes(5);

        private readonly Utility.IB2BPolicyGetter _policyGetter;
        private readonly TimeSpan _refreshInterval;
        private readonly SemaphoreSlim _semaphore = new SemaphoreSlim(1, 1);
        private volatile B2BRbacPolicy _cachedPolicy;
        private volatile bool _refreshInProgress;
        private Timer _refreshTimer;

        public B2BRbacPolicyCache(Utility.IB2BPolicyGetter policyGetter)
            : this(policyGetter, DefaultRefreshInterval)
        {
        }

        public B2BRbacPolicyCache(Utility.IB2BPolicyGetter policyGetter, TimeSpan refreshInterval)
        {
            _policyGetter = policyGetter ?? throw new ArgumentNullException(nameof(policyGetter));
            _refreshInterval = refreshInterval;
        }

        public async Task<B2BRbacPolicy> GetPolicy()
        {
            if (_cachedPolicy == null)
            {
                await _semaphore.WaitAsync();
                try
                {
                    if (_cachedPolicy == null)
                    {
                        var policyRes = await _policyGetter.Policy(new B2BRBACPolicyRequest());
                        _cachedPolicy = new B2BRbacPolicy(policyRes.Policy);
                        StartBackgroundRefresh();
                    }
                }
                finally
                {
                    _semaphore.Release();
                }
            }

            return _cachedPolicy;
        }

        private void StartBackgroundRefresh()
        {
            if (_refreshTimer == null)
            {
                _refreshTimer = new Timer(RefreshBackgroundSync, null, _refreshInterval, _refreshInterval);
            }
        }

        private void RefreshBackgroundSync(object state)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await RefreshBackground();
                }
                catch
                {
                    // Silently handle exceptions in background refresh
                }
            });
        }

        private async Task RefreshBackground()
        {
            if (_refreshInProgress) return;

            _refreshInProgress = true;
            try
            {
                var policyRes = await _policyGetter.Policy(new B2BRBACPolicyRequest());

                await _semaphore.WaitAsync();
                try
                {
                    _cachedPolicy = new B2BRbacPolicy(policyRes.Policy);
                }
                finally
                {
                    _semaphore.Release();
                }
            }
            catch
            {
                // Silently handle exceptions in background refresh
            }
            finally
            {
                _refreshInProgress = false;
            }
        }
    }

    /// <summary>
    /// Caches the consumer RBAC policy for a single Stytch project and refreshes it in the background.
    /// Create one per client; each instance only ever fetches through its own policy getter.
    /// </summary>
    public class RbacPolicyCache
    {
        private static readonly TimeSpan DefaultRefreshInterval = TimeSpan.FromMinutes(5);

        private readonly Utility.IPolicyGetter _policyGetter;
        private readonly TimeSpan _refreshInterval;
        private readonly SemaphoreSlim _semaphore = new SemaphoreSlim(1, 1);
        private volatile RbacPolicy _cachedPolicy;
        private volatile bool _refreshInProgress;
        private Timer _refreshTimer;

        public RbacPolicyCache(Utility.IPolicyGetter policyGetter)
            : this(policyGetter, DefaultRefreshInterval)
        {
        }

        public RbacPolicyCache(Utility.IPolicyGetter policyGetter, TimeSpan refreshInterval)
        {
            _policyGetter = policyGetter ?? throw new ArgumentNullException(nameof(policyGetter));
            _refreshInterval = refreshInterval;
        }

        public async Task<RbacPolicy> GetPolicy()
        {
            if (_cachedPolicy == null)
            {
                await _semaphore.WaitAsync();
                try
                {
                    if (_cachedPolicy == null)
                    {
                        var policyRes = await _policyGetter.Policy(new RBACPolicyRequest());
                        _cachedPolicy = new RbacPolicy(policyRes.Policy);
                        StartBackgroundRefresh();
                    }
                }
                finally
                {
                    _semaphore.Release();
                }
            }

            return _cachedPolicy;
        }

        private void StartBackgroundRefresh()
        {
            if (_refreshTimer == null)
            {
                _refreshTimer = new Timer(RefreshBackgroundSync, null, _refreshInterval, _refreshInterval);
            }
        }

        private void RefreshBackgroundSync(object state)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await RefreshBackground();
                }
                catch
                {
                    // Silently handle exceptions in background refresh
                }
            });
        }

        private async Task RefreshBackground()
        {
            if (_refreshInProgress) return;

            _refreshInProgress = true;
            try
            {
                var policyRes = await _policyGetter.Policy(new RBACPolicyRequest());

                await _semaphore.WaitAsync();
                try
                {
                    _cachedPolicy = new RbacPolicy(policyRes.Policy);
                }
                finally
                {
                    _semaphore.Release();
                }
            }
            catch
            {
                // Silently handle exceptions in background refresh
            }
            finally
            {
                _refreshInProgress = false;
            }
        }
    }
}
