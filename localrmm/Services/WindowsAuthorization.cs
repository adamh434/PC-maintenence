using System.Security.Principal;
using System.DirectoryServices.AccountManagement;
using Microsoft.AspNetCore.Connections.Features;

namespace LocalRmm.Services;

public static class WindowsAuthorization
{
    private static readonly object MembershipCacheGate = new();
    private static readonly Dictionary<string, (bool IsAdministrator, DateTimeOffset ExpiresAt)> MembershipCache =
        new(StringComparer.OrdinalIgnoreCase);

    public static bool IsLocalAdministratorAccount(WindowsIdentity identity, bool rejectNetworkIdentity = false)
    {
        var groups = identity.Groups;
        if (identity.User is null) return false;

        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        if (rejectNetworkIdentity && groups?.Any(group => group.Equals(network)) == true) return false;
        if (groups?.Any(group => group.Equals(administrators)) == true) return true;

        var accountSid = identity.User.Value;
        lock (MembershipCacheGate)
        {
            var now = DateTimeOffset.UtcNow;
            if (MembershipCache.TryGetValue(accountSid, out var cached) && cached.ExpiresAt > now)
                return cached.IsAdministrator;

            var isAdministrator = IsMemberOfLocalAdministrators(identity.User, administrators);
            MembershipCache[accountSid] = (isAdministrator, now.AddMinutes(isAdministrator ? 5 : 1));
            if (MembershipCache.Count > 64)
            {
                foreach (var expired in MembershipCache.Where(entry => entry.Value.ExpiresAt <= now).Select(entry => entry.Key).ToArray())
                    MembershipCache.Remove(expired);
            }
            return isAdministrator;
        }
    }

    private static bool IsMemberOfLocalAdministrators(SecurityIdentifier user, SecurityIdentifier administrators)
    {
        // A loopback Negotiate/NTLM token can be filtered even when the
        // authenticated Windows account is a member of local Administrators.
        // Verify the account SID against the local group instead of requiring
        // the elevated SID to be enabled in the browser's network token.
        try
        {
            using var context = new PrincipalContext(ContextType.Machine);
            using var group = GroupPrincipal.FindByIdentity(context, IdentityType.Sid, administrators.Value);
            if (group is null) return false;
            foreach (var member in group.GetMembers(recursive: true))
            {
                using (member)
                    if (member.Sid?.Equals(user) == true) return true;
            }
        }
        catch { }
        return false;
    }

    public static bool IsAuthorizedNamedPipeClient(HttpContext context)
    {
        var feature = context.Features.Get<IConnectionNamedPipeFeature>();
        if (feature is null) return false;

        var authorized = false;
        try
        {
            feature.NamedPipe.RunAsClient(() =>
            {
                using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                authorized = IsLocalAdministratorAccount(identity, rejectNetworkIdentity: true);
            });
        }
        catch
        {
            return false;
        }
        return authorized;
    }
}
