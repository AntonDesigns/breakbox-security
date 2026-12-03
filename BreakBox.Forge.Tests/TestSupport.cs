// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Diagnostics;
using BreakBox.Forge;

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

// Stands in for the real process runner so the compiler wrapper's logic (the flags it passes, how it
// reads nm) can be driven on any host, Windows CI included, without a gcc on PATH. It answers from a
// per-program script and records every call so a test can assert on what gcc was asked to do.
internal sealed class FakeProcessRunner : IProcessRunner
{
    private readonly Func<string, IReadOnlyList<string>, ProcessOutcome> _respond;

    public List<(string File, IReadOnlyList<string> Args)> Calls { get; } = [];

    public FakeProcessRunner(Func<string, IReadOnlyList<string>, ProcessOutcome> respond) => _respond = respond;

    public ProcessOutcome Run(string file, IReadOnlyList<string> args)
    {
        Calls.Add((file, args));
        return _respond(file, args);
    }
}

// A compiler that skips the toolchain and hands back a fixed result, so the end-to-end forge logic can
// be tested on any host. It remembers the output directory it was asked to build into.
internal sealed class StubCompiler : INativeCompiler
{
    private readonly CompiledTarget _result;

    public string? LastOutputDir { get; private set; }

    public StubCompiler(CompiledTarget result) => _result = result;

    public CompiledTarget Compile(VulnerableTarget target, string outputDir)
    {
        LastOutputDir = outputDir;
        return _result;
    }
}
