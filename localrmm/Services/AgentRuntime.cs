namespace LocalRmm.Services;

public sealed record AgentRuntime(bool IsWindowsService, bool IsDashboardProxy)
{
    public const string PipeName = "LocalRmmAgent";
    public bool IsPrivilegedAgent => IsWindowsService;
}
