// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Diagnostics;

namespace BreakBox.Forge.Tests;

// A throwaway working directory for a forged target, cleaned up when the test ends.
internal sealed class TempDir : IDisposable
{
    public string Root { get; } =
        System.IO.Path.Combine(System.IO.Path.GetTempPath(), "bbforge-" + Guid.NewGuid().ToString("N"));

    public TempDir() => Directory.CreateDirectory(Root);

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch { /* best effort cleanup */ }
    }
}

// Lets the native tests ask whether the build toolchain is here, so they skip cleanly on a host
// without it (a Windows CI leg) instead of failing.
internal static class NativeTools
{
    public static bool Available(params string[] tools) => tools.All(CanRun);

    private static bool CanRun(string tool)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(tool, "--version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            });
            if (p is null) return false;
            p.WaitForExit(3000);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
