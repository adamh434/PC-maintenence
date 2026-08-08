using System.IO.Pipes;
using System.Net;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace LocalRmm.Services;

public sealed class AgentPipeClient : IDisposable
{
    private readonly SocketsHttpHandler _handler;
    private readonly HttpClient _client;

    public AgentPipeClient()
    {
        _handler = new SocketsHttpHandler
        {
            UseCookies = false,
            AllowAutoRedirect = false,
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            ConnectCallback = ConnectAsync
        };
        _client = new HttpClient(_handler)
        {
            BaseAddress = new Uri("http://localhost"),
            Timeout = TimeSpan.FromMinutes(10)
        };
    }

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext _, CancellationToken token)
    {
        var pipe = new NamedPipeClientStream(
            ".",
            AgentRuntime.PipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Impersonation);
        try
        {
            await pipe.ConnectAsync(TimeSpan.FromSeconds(5), token);
            if (!IsOwnedByLocalSystem(pipe.SafePipeHandle))
                throw new SecurityException("The management pipe is not owned by LocalSystem.");
            return pipe;
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
    }

    public async Task ForwardAsync(HttpContext context)
    {
        using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method), context.Request.Path.ToString() + context.Request.QueryString.ToString());
        if (context.Request.ContentLength is > 0 || context.Request.Headers.ContainsKey("Transfer-Encoding"))
            request.Content = new StreamContent(context.Request.Body);

        foreach (var header in context.Request.Headers)
        {
            if (header.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase) ||
                header.Key.Equals("Host", StringComparison.OrdinalIgnoreCase)) continue;
            if (!request.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray()))
                request.Content?.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
        }
        request.Headers.Host = "localhost";

        using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, context.RequestAborted);
        context.Response.StatusCode = (int)response.StatusCode;
        foreach (var header in response.Headers)
            context.Response.Headers[header.Key] = header.Value.ToArray();
        foreach (var header in response.Content.Headers)
            context.Response.Headers[header.Key] = header.Value.ToArray();
        context.Response.Headers.Remove("transfer-encoding");
        await response.Content.CopyToAsync(context.Response.Body, context.RequestAborted);
    }

    public async Task PostJsonAsync(string path, object payload, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(payload) };
        using var response = await _client.SendAsync(request, token);
        if (response.StatusCode != HttpStatusCode.OK) response.EnsureSuccessStatusCode();
    }

    private static bool IsOwnedByLocalSystem(SafePipeHandle handle)
    {
        var result = GetSecurityInfo(handle, SeKernelObject, OwnerSecurityInformation, out var owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var descriptor);
        if (result != 0) throw new SecurityException($"Could not verify the management pipe owner (Win32 error {result}).");
        try
        {
            if (owner == IntPtr.Zero) return false;
            var actual = new SecurityIdentifier(owner);
            return actual.IsWellKnown(WellKnownSidType.LocalSystemSid);
        }
        finally
        {
            if (descriptor != IntPtr.Zero) _ = LocalFree(descriptor);
        }
    }

    public void Dispose()
    {
        _client.Dispose();
        _handler.Dispose();
    }

    private const uint SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 0x00000001;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        SafePipeHandle handle,
        uint objectType,
        uint securityInfo,
        out IntPtr owner,
        IntPtr group,
        IntPtr dacl,
        IntPtr sacl,
        out IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
