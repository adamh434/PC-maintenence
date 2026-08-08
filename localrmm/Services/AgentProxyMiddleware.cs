namespace LocalRmm.Services;

public sealed class AgentProxyMiddleware
{
    private readonly RequestDelegate _next;
    public AgentProxyMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context, AgentPipeClient client)
    {
        if (!context.Request.Path.StartsWithSegments("/api") ||
            context.Request.Path.Equals("/api/windows-update-settings"))
        {
            await _next(context);
            return;
        }

        try { await client.ForwardAsync(context); }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { }
        catch (Exception exception)
        {
            if (context.Response.HasStarted) return;
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsJsonAsync(new { error = "The management agent is unavailable.", detail = exception.Message });
        }
    }
}
