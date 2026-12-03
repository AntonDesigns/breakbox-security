// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Diagnostics;

namespace BreakBox.Forge;

// The one real runner: spawn the process with its arguments, capture both streams, wait, hand back the
// result. This is the only code in the forge that actually starts a toolchain process.
public sealed class SystemProcessRunner : IProcessRunner
{
    public ProcessOutcome Run(string file, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {file}");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(30_000);
        return new ProcessOutcome(process.ExitCode, stdout, stderr);
    }
}
