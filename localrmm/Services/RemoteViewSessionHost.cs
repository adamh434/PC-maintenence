using System.Diagnostics;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace LocalRmm.Services;

// Runs in the signed-in user's session. The endpoint service cannot capture an
// interactive desktop from session 0, so this small companion exposes a
// consent-gated screenshot operation and a fixed, token-bound input schema over
// a local ACL-protected pipe. It never accepts shell commands or arbitrary APIs.
public static class RemoteViewSessionHost
{
    private const int ConsentMinutes = 10;
    private static DateTimeOffset _viewConsentUntil = DateTimeOffset.MinValue;
    private static DateTimeOffset _controlUntil = DateTimeOffset.MinValue;
    private static string? _controlToken;
    private static Process? _controlIndicator;
    private static string? _controlStopPath;
    private static DateTimeOffset _remoteAccessBlockedUntil = DateTimeOffset.MinValue;

    // A redeploy/uninstall needs this helper to let go of its own exe file. It used to
    // only ever be hard-killed (via WMI Terminate), which mostly worked, but left a
    // window where a redeploy could race a still-exiting process and fail with "file in
    // use". This flag file gives the installer a way to ask nicely first: it lives next
    // to the exe (which the low-privilege signed-in user already has read access to, per
    // the installer's icacls grant), so any signed-in user's helper can see it.
    private static readonly string StopSignalPath = Path.Combine(AppContext.BaseDirectory, "view-helper-stop.flag");

    public static async Task RunAsync()
    {
        if (!OperatingSystem.IsWindows()) return;
        var sessionId = Process.GetCurrentProcess().SessionId;
        using var singleton = new Mutex(initiallyOwned: true, $"Local\\LocalRmmEndpointViewHelper-{sessionId}", out var created);
        if (!created) return;

        using var stopRequested = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!stopRequested.IsCancellationRequested)
            {
                if (File.Exists(StopSignalPath))
                {
                    stopRequested.Cancel();
                    return;
                }
                try { await Task.Delay(TimeSpan.FromSeconds(1), stopRequested.Token); }
                catch (OperationCanceledException) { return; }
            }
        });

        while (!stopRequested.IsCancellationRequested)
        {
            await using var pipe = CreatePipe(sessionId);
            try
            {
                await pipe.WaitForConnectionAsync(stopRequested.Token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            try
            {
                using var reader = new BinaryReader(pipe, Encoding.UTF8, leaveOpen: true);
                using var writer = new BinaryWriter(pipe, Encoding.UTF8, leaveOpen: true);
                var request = reader.ReadString();
                if (string.Equals(request, "capture", StringComparison.Ordinal))
                {
                    if (!HasViewConsent())
                    {
                        WriteError(writer, "The signed-in user declined or did not answer the remote-view request.");
                        continue;
                    }
                    var image = await CaptureJpegAsync();
                    writer.Write(image.Length);
                    writer.Write(image);
                    writer.Flush();
                    continue;
                }

                var payload = reader.ReadString();
                if (string.Equals(request, "control_start", StringComparison.Ordinal))
                {
                    if (!ValidToken(payload)) { WriteError(writer, "Invalid remote-control session token."); continue; }
                    if (!HasControlConsent(payload))
                    {
                        WriteError(writer, "The signed-in user declined or did not answer the remote-control request.");
                        continue;
                    }
                    WriteSuccess(writer);
                    continue;
                }
                if (string.Equals(request, "control_stop", StringComparison.Ordinal))
                {
                    if (CryptographicEquals(_controlToken, payload)) RevokeControl();
                    WriteSuccess(writer);
                    continue;
                }
                if (string.Equals(request, "input", StringComparison.Ordinal))
                {
                    using var document = JsonDocument.Parse(payload);
                    var root = document.RootElement;
                    var token = root.TryGetProperty("session_token", out var tokenNode) ? tokenNode.GetString() : null;
                    if (!ControlAuthorized(token)) { WriteError(writer, "Remote-control consent has expired or the session is not authorized."); continue; }
                    ApplyInput(root);
                    WriteSuccess(writer);
                    continue;
                }
                WriteError(writer, "Unsupported remote-view request.");
            }
            catch (Exception exception)
            {
                // A disconnected controller should not end the per-user helper, but we
                // still want the controller to see *why* the request failed instead of
                // just losing the connection (which surfaces as an opaque end-of-stream
                // error), and we want a local trail for diagnosis.
                LogHelperError(exception);
                try
                {
                    if (pipe.IsConnected)
                    {
                        using var errorWriter = new BinaryWriter(pipe, Encoding.UTF8, leaveOpen: true);
                        WriteError(errorWriter, DescribeForController(exception));
                    }
                }
                catch
                {
                    // Pipe is already gone; nothing more we can do for this connection.
                }
            }
        }
    }

    private static NamedPipeServerStream CreatePipe(int sessionId)
    {
        var security = new PipeSecurity();
        var user = WindowsIdentity.GetCurrent().User ?? throw new InvalidOperationException("The interactive user SID is unavailable.");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.SetOwner(user);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create($"LocalRmmEndpointView_{sessionId}", PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 64 * 1024, 64 * 1024, security);
    }

    private static bool HasViewConsent()
    {
        if (StopRequested()) { RevokeAllByUser(); return false; }
        if (DateTimeOffset.UtcNow < _remoteAccessBlockedUntil) return false;
        if (DateTimeOffset.UtcNow < _viewConsentUntil || DateTimeOffset.UtcNow < _controlUntil) return true;
        var result = MessageBoxW(IntPtr.Zero,
            $"A localRMM administrator is requesting view-only access to your screen.\n\nAllow screen viewing for {ConsentMinutes} minutes?",
            "localRMM remote view", 0x00000001u | 0x00000030u | 0x00040000u);
        if (result != 1) return false;
        _viewConsentUntil = DateTimeOffset.UtcNow.AddMinutes(ConsentMinutes);
        return true;
    }

    private static bool HasControlConsent(string token)
    {
        if (StopRequested()) { RevokeAllByUser(); return false; }
        if (DateTimeOffset.UtcNow < _remoteAccessBlockedUntil) return false;
        if (ControlAuthorized(token)) return true;
        var result = MessageBoxW(IntPtr.Zero,
            $"A localRMM administrator is requesting control of your mouse and keyboard. They will be able to interact with your current desktop.\n\nAllow remote control for {ConsentMinutes} minutes?",
            "localRMM remote control", 0x00000001u | 0x00000030u | 0x00040000u);
        if (result != 1) return false;
        _controlToken = token;
        _controlUntil = DateTimeOffset.UtcNow.AddMinutes(ConsentMinutes);
        _viewConsentUntil = _controlUntil;
        StartControlIndicator();
        return true;
    }

    private static bool ControlAuthorized(string? token)
    {
        if (StopRequested())
        {
            RevokeAllByUser();
            return false;
        }
        if (DateTimeOffset.UtcNow >= _controlUntil)
        {
            RevokeControl();
            return false;
        }
        return ValidToken(token) && CryptographicEquals(_controlToken, token);
    }

    private static bool StopRequested() => !string.IsNullOrWhiteSpace(_controlStopPath) && File.Exists(_controlStopPath);

    private static void RevokeAllByUser()
    {
        RevokeControl();
        _viewConsentUntil = DateTimeOffset.MinValue;
        _remoteAccessBlockedUntil = DateTimeOffset.UtcNow.AddMinutes(ConsentMinutes);
    }

    private static void RevokeControl()
    {
        try { Send([MouseButton(MouseLeftUp), MouseButton(MouseRightUp)]); } catch { }
        _controlUntil = DateTimeOffset.MinValue;
        _controlToken = null;
        try { if (_controlIndicator is { HasExited: false }) _controlIndicator.Kill(entireProcessTree: true); } catch { }
        _controlIndicator?.Dispose();
        _controlIndicator = null;
        try { if (!string.IsNullOrWhiteSpace(_controlStopPath) && File.Exists(_controlStopPath)) File.Delete(_controlStopPath); } catch { }
        _controlStopPath = null;
    }

    private static void StartControlIndicator()
    {
        try
        {
            if (_controlIndicator is { HasExited: false }) _controlIndicator.Kill(entireProcessTree: true);
            _controlIndicator?.Dispose();
            _controlStopPath = Path.Combine(Path.GetTempPath(), $"pcma-control-stop-{Process.GetCurrentProcess().SessionId}.flag");
            try { if (File.Exists(_controlStopPath)) File.Delete(_controlStopPath); } catch { }
            var escaped = _controlStopPath.Replace("'", "''");
            var script = $$"""
                Add-Type -AssemblyName PresentationFramework
                $w = New-Object Windows.Window
                $w.Title = 'localRMM remote control'
                $w.Width = 320; $w.Height = 92; $w.Topmost = $true; $w.ShowInTaskbar = $false
                $w.WindowStyle = 'None'; $w.ResizeMode = 'NoResize'; $w.Background = '#182033'
                $p = New-Object Windows.Controls.StackPanel; $p.Margin = 12
                $t = New-Object Windows.Controls.TextBlock; $t.Text = 'localRMM: Remote control active'; $t.Foreground = '#FFFFFF'; $t.FontWeight = 'Bold'
                $b = New-Object Windows.Controls.Button; $b.Content = 'Stop remote access'; $b.Margin = '0,10,0,0'; $b.Height = 28
                $b.Add_Click({ [IO.File]::WriteAllText('{{escaped}}','stop'); $w.Close() })
                $p.Children.Add($t) | Out-Null; $p.Children.Add($b) | Out-Null; $w.Content = $p
                $w.Add_Loaded({ $a=[Windows.SystemParameters]::WorkArea; $w.Left=$a.Right-$w.Width-12; $w.Top=$a.Top+12 })
                $timer = New-Object Windows.Threading.DispatcherTimer; $timer.Interval = [TimeSpan]::FromMinutes({{ConsentMinutes}})
                $timer.Add_Tick({ $timer.Stop(); $w.Close() }); $timer.Start(); $w.ShowDialog() | Out-Null
                """;
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            _controlIndicator = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoLogo -NoProfile -NonInteractive -STA -WindowStyle Hidden -EncodedCommand {encoded}",
                UseShellExecute = false,
                CreateNoWindow = true
            });
        }
        catch
        {
            // Consent still expires and can be revoked from the controller if the indicator cannot start.
        }
    }

    private static bool ValidToken(string? token) => token is { Length: 64 } && token.All(Uri.IsHexDigit);
    private static bool CryptographicEquals(string? left, string? right)
    {
        if (!ValidToken(left) || !ValidToken(right)) return false;
        return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(left!), Convert.FromHexString(right!));
    }

    private static void ApplyInput(JsonElement input)
    {
        var type = input.TryGetProperty("type", out var typeNode) ? typeNode.GetString() ?? "" : "";
        switch (type)
        {
            case "mouse_move":
                Send([MouseMove(Normalized(input, "x"), Normalized(input, "y"))]);
                return;
            case "mouse_button":
            {
                var x = Normalized(input, "x"); var y = Normalized(input, "y");
                var button = input.TryGetProperty("button", out var buttonNode) ? buttonNode.GetString() : "left";
                var state = input.TryGetProperty("state", out var stateNode) ? stateNode.GetString() : "up";
                var flag = (button, state) switch
                {
                    ("left", "down") => MouseLeftDown, ("left", "up") => MouseLeftUp,
                    ("right", "down") => MouseRightDown, ("right", "up") => MouseRightUp,
                    _ => throw new InvalidDataException("Invalid mouse button event.")
                };
                Send([MouseMove(x, y), MouseButton(flag)]);
                return;
            }
            case "mouse_click":
            {
                var x = Normalized(input, "x");
                var y = Normalized(input, "y");
                var button = input.TryGetProperty("button", out var buttonNode) ? buttonNode.GetString() : "left";
                var clicks = input.TryGetProperty("clicks", out var clicksNode) && clicksNode.TryGetInt32(out var count) ? Math.Clamp(count, 1, 2) : 1;
                var down = button == "right" ? MouseRightDown : MouseLeftDown;
                var up = button == "right" ? MouseRightUp : MouseLeftUp;
                var events = new List<INPUT> { MouseMove(x, y) };
                for (var index = 0; index < clicks; index++)
                {
                    events.Add(MouseButton(down));
                    events.Add(MouseButton(up));
                }
                Send(events);
                return;
            }
            case "wheel":
            {
                var x = Normalized(input, "x");
                var y = Normalized(input, "y");
                var delta = input.TryGetProperty("delta", out var deltaNode) && deltaNode.TryGetInt32(out var raw)
                    ? Math.Clamp(raw, -1200, 1200) : 0;
                if (delta == 0) return;
                Send([MouseMove(x, y), new INPUT
                {
                    Type = InputMouse,
                    Data = new InputUnion { Mouse = new MOUSEINPUT { MouseData = unchecked((uint)delta), Flags = MouseWheel } }
                }]);
                return;
            }
            case "key":
                SendKey(input);
                return;
            default:
                throw new InvalidDataException("Unsupported remote input event.");
        }
    }

    private static void SendKey(JsonElement input)
    {
        var key = input.TryGetProperty("key", out var keyNode) ? keyNode.GetString() ?? "" : "";
        if (key.Length is 0 or > 32) throw new InvalidDataException("Invalid key input.");
        var control = input.TryGetProperty("ctrl", out var ctrlNode) && ctrlNode.ValueKind == JsonValueKind.True;
        var alt = input.TryGetProperty("alt", out var altNode) && altNode.ValueKind == JsonValueKind.True;
        var shift = input.TryGetProperty("shift", out var shiftNode) && shiftNode.ValueKind == JsonValueKind.True;

        if (key.Length == 1 && !control && !alt)
        {
            var scan = key[0];
            Send([Keyboard(0, scan, KeyUnicode), Keyboard(0, scan, KeyUnicode | KeyUp)]);
            return;
        }

        var virtualKey = VirtualKey(key, out var impliedShift);
        if (virtualKey == 0) throw new InvalidDataException("That key is not supported for remote control.");
        shift |= impliedShift;
        var events = new List<INPUT>();
        if (control) events.Add(Keyboard(VkControl));
        if (alt) events.Add(Keyboard(VkMenu));
        if (shift) events.Add(Keyboard(VkShift));
        events.Add(Keyboard(virtualKey));
        events.Add(Keyboard(virtualKey, flags: KeyUp));
        if (shift) events.Add(Keyboard(VkShift, flags: KeyUp));
        if (alt) events.Add(Keyboard(VkMenu, flags: KeyUp));
        if (control) events.Add(Keyboard(VkControl, flags: KeyUp));
        Send(events);
    }

    private static ushort VirtualKey(string key, out bool impliedShift)
    {
        impliedShift = false;
        if (key.Length == 1)
        {
            var value = VkKeyScanW(key[0]);
            if (value == -1) return 0;
            impliedShift = (value & 0x0100) != 0;
            return (ushort)(value & 0xff);
        }
        if (key.Length is 2 or 3 && key[0] == 'F' && int.TryParse(key[1..], out var function) && function is >= 1 and <= 12)
            return (ushort)(0x70 + function - 1);
        return key switch
        {
            "Backspace" => 0x08, "Tab" => 0x09, "Enter" => 0x0D, "Shift" => VkShift,
            "Control" => VkControl, "Alt" => VkMenu, "Escape" => 0x1B, " " => 0x20,
            "PageUp" => 0x21, "PageDown" => 0x22, "End" => 0x23, "Home" => 0x24,
            "ArrowLeft" => 0x25, "ArrowUp" => 0x26, "ArrowRight" => 0x27, "ArrowDown" => 0x28,
            "Insert" => 0x2D, "Delete" => 0x2E,
            _ => 0
        };
    }

    private static int Normalized(JsonElement input, string name)
    {
        if (!input.TryGetProperty(name, out var node) || !node.TryGetDouble(out var value) || !double.IsFinite(value))
            throw new InvalidDataException("Invalid pointer position.");
        return (int)Math.Round(Math.Clamp(value, 0, 1) * 65535);
    }

    private static INPUT MouseMove(int x, int y) => new()
    {
        Type = InputMouse,
        Data = new InputUnion { Mouse = new MOUSEINPUT { X = x, Y = y, Flags = MouseMoveFlag | MouseAbsolute | MouseVirtualDesk } }
    };
    private static INPUT MouseButton(uint flags) => new()
    {
        Type = InputMouse,
        Data = new InputUnion { Mouse = new MOUSEINPUT { Flags = flags } }
    };
    private static INPUT Keyboard(ushort key, ushort scan = 0, uint flags = 0) => new()
    {
        Type = InputKeyboard,
        Data = new InputUnion { Keyboard = new KEYBDINPUT { VirtualKey = key, ScanCode = scan, Flags = flags } }
    };
    private static void Send(IReadOnlyCollection<INPUT> events)
    {
        var values = events.ToArray();
        var sent = SendInput((uint)values.Length, values, Marshal.SizeOf<INPUT>());
        if (sent != (uint)values.Length) throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows rejected remote input.");
    }

    // Captures the virtual desktop directly via GDI in-process. Deliberately avoids
    // shelling out to powershell.exe: an encoded "Add-Type ... CopyFromScreen" script
    // is exactly the shape AV/EDR script-content heuristics (AMSI) flag as malicious,
    // which previously made capture fail unpredictably depending on the endpoint's
    // AV policy. A compiled P/Invoke capture has no script surface to scan.
    private static Task<byte[]> CaptureJpegAsync() => Task.Run(() =>
    {
        var left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        var top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        var width = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        var height = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if (width <= 0 || height <= 0) throw new InvalidOperationException("No interactive desktop is available.");
        var scale = Math.Min(1d, Math.Min(1600d / width, 900d / height));
        var outputWidth = Math.Max(1, (int)Math.Round(width * scale));
        var outputHeight = Math.Max(1, (int)Math.Round(height * scale));

        var screenDc = GetDC(IntPtr.Zero);
        if (screenDc == IntPtr.Zero) throw new InvalidOperationException("Could not access the desktop for screen capture.");
        var memoryDc = IntPtr.Zero;
        var bitmap = IntPtr.Zero;
        var previousBitmap = IntPtr.Zero;
        try
        {
            memoryDc = CreateCompatibleDC(screenDc);
            if (memoryDc == IntPtr.Zero) throw new InvalidOperationException("Could not create a capture surface.");
            bitmap = CreateCompatibleBitmap(screenDc, outputWidth, outputHeight);
            if (bitmap == IntPtr.Zero) throw new InvalidOperationException("Could not allocate a capture bitmap.");
            previousBitmap = SelectObject(memoryDc, bitmap);
            var captured = outputWidth == width && outputHeight == height
                ? BitBlt(memoryDc, 0, 0, width, height, screenDc, left, top, SrcCopy)
                : SetStretchBltMode(memoryDc, ColorOnColor) != 0 &&
                  StretchBlt(memoryDc, 0, 0, outputWidth, outputHeight, screenDc, left, top, width, height, SrcCopy);
            if (!captured)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows refused the screen capture.");

            using var managedBitmap = System.Drawing.Image.FromHbitmap(bitmap);
            using var stream = new MemoryStream();
            var codec = System.Drawing.Imaging.ImageCodecInfo.GetImageEncoders()
                .First(x => x.MimeType == "image/jpeg");
            using var parameters = new System.Drawing.Imaging.EncoderParameters(1);
            parameters.Param[0] = new System.Drawing.Imaging.EncoderParameter(System.Drawing.Imaging.Encoder.Quality, 50L);
            managedBitmap.Save(stream, codec, parameters);

            var bytes = stream.ToArray();
            if (bytes.Length is 0 or > 15 * 1024 * 1024) throw new InvalidDataException("The captured frame is empty or too large.");
            return bytes;
        }
        finally
        {
            if (previousBitmap != IntPtr.Zero) SelectObject(memoryDc, previousBitmap);
            if (bitmap != IntPtr.Zero) DeleteObject(bitmap);
            if (memoryDc != IntPtr.Zero) DeleteDC(memoryDc);
            ReleaseDC(IntPtr.Zero, screenDc);
        }
    });

    private static readonly string LogPath = Path.Combine(Path.GetTempPath(), "pcma-view-helper.log");

    private static void LogHelperError(Exception exception)
    {
        try
        {
            File.AppendAllText(LogPath, $"{DateTimeOffset.UtcNow:O} [session {Process.GetCurrentProcess().SessionId}] {exception}{Environment.NewLine}");
        }
        catch
        {
            // Best-effort diagnostics only; never let logging itself break the helper.
        }
    }

    private static string DescribeForController(Exception exception) => exception switch
    {
        TimeoutException => "Screen capture timed out on the endpoint (locked screen, disconnected session, or blocked desktop capture).",
        InvalidOperationException { Message: var m } when m.Contains("interactive desktop", StringComparison.OrdinalIgnoreCase)
            => "No interactive desktop is available on the endpoint (screen locked or session disconnected).",
        _ => $"Remote view failed on the endpoint: {exception.Message}"
    };

    private static void WriteError(BinaryWriter writer, string message)
    {
        var bytes = Encoding.UTF8.GetBytes(message);
        writer.Write(-1);
        writer.Write(bytes.Length);
        writer.Write(bytes);
        writer.Flush();
    }

    private static void WriteSuccess(BinaryWriter writer)
    {
        writer.Write(0);
        writer.Flush();
    }

    private const uint InputMouse = 0;
    private const uint InputKeyboard = 1;
    private const uint MouseMoveFlag = 0x0001;
    private const uint MouseLeftDown = 0x0002;
    private const uint MouseLeftUp = 0x0004;
    private const uint MouseRightDown = 0x0008;
    private const uint MouseRightUp = 0x0010;
    private const uint MouseWheel = 0x0800;
    private const uint MouseVirtualDesk = 0x4000;
    private const uint MouseAbsolute = 0x8000;
    private const uint KeyUp = 0x0002;
    private const uint KeyUnicode = 0x0004;
    private const ushort VkShift = 0x10;
    private const ushort VkControl = 0x11;
    private const ushort VkMenu = 0x12;

    [StructLayout(LayoutKind.Sequential)]
    private struct INPUT { public uint Type; public InputUnion Data; }
    [StructLayout(LayoutKind.Explicit)]
    private struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT Mouse;
        [FieldOffset(0)] public KEYBDINPUT Keyboard;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct MOUSEINPUT
    {
        public int X;
        public int Y;
        public uint MouseData;
        public uint Flags;
        public uint Time;
        public UIntPtr ExtraInfo;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct KEYBDINPUT
    {
        public ushort VirtualKey;
        public ushort ScanCode;
        public uint Flags;
        public uint Time;
        public UIntPtr ExtraInfo;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int MessageBoxW(IntPtr window, string text, string caption, uint type);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint inputCount, INPUT[] inputs, int inputSize);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern short VkKeyScanW(char character);

    private const int SM_XVIRTUALSCREEN = 76;
    private const int SM_YVIRTUALSCREEN = 77;
    private const int SM_CXVIRTUALSCREEN = 78;
    private const int SM_CYVIRTUALSCREEN = 79;
    private const uint SrcCopy = 0x00CC0020;
    private const int ColorOnColor = 3;

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr window);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr window, IntPtr dc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr dc);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr dc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleBitmap(IntPtr dc, int width, int height);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr dc, IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr gdiObject);

    [DllImport("gdi32.dll")]
    private static extern bool BitBlt(IntPtr destinationDc, int x, int y, int width, int height,
        IntPtr sourceDc, int sourceX, int sourceY, uint rasterOperation);

    [DllImport("gdi32.dll")]
    private static extern int SetStretchBltMode(IntPtr dc, int mode);

    [DllImport("gdi32.dll")]
    private static extern bool StretchBlt(IntPtr destinationDc, int x, int y, int width, int height,
        IntPtr sourceDc, int sourceX, int sourceY, int sourceWidth, int sourceHeight, uint rasterOperation);
}
