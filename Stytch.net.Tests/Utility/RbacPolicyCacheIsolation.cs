using Stytch.net.Models;

namespace Stytch.net.Tests.Utility;

public class RbacPolicyCacheIsolation
{
    private class MutableB2BPolicyGetter : net.Utility.IB2BPolicyGetter
    {
        public B2BRBACPolicy Current { get; set; }

        public MutableB2BPolicyGetter(B2BRBACPolicy policy)
        {
            Current = policy;
        }

        public Task<B2BRBACPolicyResponse> Policy(B2BRBACPolicyRequest request)
        {
            return Task.FromResult(new B2BRBACPolicyResponse() { Policy = Current });
        }
    }

    private class MutablePolicyGetter : net.Utility.IPolicyGetter
    {
        public RBACPolicy Current { get; set; }

        public MutablePolicyGetter(RBACPolicy policy)
        {
            Current = policy;
        }

        public Task<RBACPolicyResponse> Policy(RBACPolicyRequest request)
        {
            return Task.FromResult(new RBACPolicyResponse() { Policy = Current });
        }
    }

    // A policy where "admin" may perform every action on the given resource.
    private static B2BRBACPolicy B2BPolicyGranting(string resourceId) => new B2BRBACPolicy()
    {
        Resources = new List<B2BRBACPolicyResource>()
        {
            new B2BRBACPolicyResource() { ResourceId = resourceId, Actions = new List<string>() { "read" } }
        },
        Roles = new List<B2BRBACPolicyRole>()
        {
            new B2BRBACPolicyRole
            {
                RoleId = "admin",
                Permissions = new List<B2BRBACPolicyRolePermission>()
                {
                    new B2BRBACPolicyRolePermission() { ResourceId = resourceId, Actions = new List<string>() { "*" } }
                }
            }
        }
    };

    private static RBACPolicy PolicyGranting(string resourceId) => new RBACPolicy()
    {
        Resources = new List<RBACPolicyResource>()
        {
            new RBACPolicyResource() { ResourceId = resourceId, Actions = new List<string>() { "read" } }
        },
        Roles = new List<RBACPolicyRole>()
        {
            new RBACPolicyRole
            {
                RoleId = "admin",
                Permissions = new List<RBACPolicyRolePermission>()
                {
                    new RBACPolicyRolePermission() { ResourceId = resourceId, Actions = new List<string>() { "*" } }
                }
            }
        }
    };

    private static AuthorizationParams AdminReads(string resourceId) => new AuthorizationParams
    {
        ResourceID = resourceId,
        Action = "read",
        Roles = new List<string>() { "admin" }
    };

    [Fact]
    public async Task StaticB2BAuthorizeUsesThePolicyOfTheGivenGetter()
    {
        var getterA = new MutableB2BPolicyGetter(B2BPolicyGranting("project-a-docs"));
        var getterB = new MutableB2BPolicyGetter(B2BPolicyGranting("project-b-docs"));

#pragma warning disable CS0618 // exercises the obsolete getter overload on purpose
        Assert.True(await net.Utility.AuthorizeRbacRoles(getterA, AdminReads("project-a-docs")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(getterB, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(getterB, AdminReads("project-a-docs")));
#pragma warning restore CS0618
    }

    [Fact]
    public async Task StaticConsumerAuthorizeUsesThePolicyOfTheGivenGetter()
    {
        var getterA = new MutablePolicyGetter(PolicyGranting("project-a-docs"));
        var getterB = new MutablePolicyGetter(PolicyGranting("project-b-docs"));

#pragma warning disable CS0618 // exercises the obsolete getter overload on purpose
        Assert.True(await net.Utility.AuthorizeRbacRoles(getterA, AdminReads("project-a-docs")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(getterB, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(getterB, AdminReads("project-a-docs")));
#pragma warning restore CS0618
    }

    [Fact]
    public async Task B2BCachesKeepEachClientsOwnPolicy()
    {
        var cacheA = new B2BRbacPolicyCache(new MutableB2BPolicyGetter(B2BPolicyGranting("project-a-docs")));
        var cacheB = new B2BRbacPolicyCache(new MutableB2BPolicyGetter(B2BPolicyGranting("project-b-docs")));

        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("project-a-docs")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("project-a-docs")));
    }

    [Fact]
    public async Task B2BBackgroundRefreshUsesEachCachesOwnGetter()
    {
        var getterA = new MutableB2BPolicyGetter(B2BPolicyGranting("a-v1"));
        var getterB = new MutableB2BPolicyGetter(B2BPolicyGranting("b-v1"));
        var cacheA = new B2BRbacPolicyCache(getterA, TimeSpan.FromMilliseconds(50));
        var cacheB = new B2BRbacPolicyCache(getterB, TimeSpan.FromMilliseconds(50));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("a-v1")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("b-v1")));

        getterA.Current = B2BPolicyGranting("a-v2");
        getterB.Current = B2BPolicyGranting("b-v2");

        await WaitUntil(async () => await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("a-v2")) &&
                                    await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("b-v2")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("b-v2")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("a-v2")));
    }

    [Fact]
    public async Task ConsumerCachesKeepEachClientsOwnPolicy()
    {
        var cacheA = new RbacPolicyCache(new MutablePolicyGetter(PolicyGranting("project-a-docs")));
        var cacheB = new RbacPolicyCache(new MutablePolicyGetter(PolicyGranting("project-b-docs")));

        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("project-a-docs")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("project-b-docs")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("project-a-docs")));
    }

    [Fact]
    public async Task ConsumerBackgroundRefreshUsesEachCachesOwnGetter()
    {
        var getterA = new MutablePolicyGetter(PolicyGranting("a-v1"));
        var getterB = new MutablePolicyGetter(PolicyGranting("b-v1"));
        var cacheA = new RbacPolicyCache(getterA, TimeSpan.FromMilliseconds(50));
        var cacheB = new RbacPolicyCache(getterB, TimeSpan.FromMilliseconds(50));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("a-v1")));
        Assert.True(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("b-v1")));

        getterA.Current = PolicyGranting("a-v2");
        getterB.Current = PolicyGranting("b-v2");

        await WaitUntil(async () => await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("a-v2")) &&
                                    await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("b-v2")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheA, AdminReads("b-v2")));
        Assert.False(await net.Utility.AuthorizeRbacRoles(cacheB, AdminReads("a-v2")));
    }

    private static async Task WaitUntil(Func<Task<bool>> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!await condition())
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the background refresh");
            await Task.Delay(25);
        }
    }
}
