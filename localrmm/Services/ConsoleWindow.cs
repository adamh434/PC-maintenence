using System.Runtime.InteropServices;

namespace LocalRmm.Services;

public static class ConsoleWindow
{
    public static void HideIfOwned()
    {
        if (!OperatingSystem.IsWindows()) return;
        var attachedProcesses = new uint[2];
        if (GetConsoleProcessList(attachedProcesses, (uint)attachedProcesses.Length) != 1) return;
        var window = GetConsoleWindow();
        if (window != IntPtr.Zero) _ = ShowWindow(window, 0);
    }

    [DllImport("kernel32.dll")]
    private static extern uint GetConsoleProcessList([Out] uint[] processList, uint processCount);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetConsoleWindow();

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr window, int command);
}
