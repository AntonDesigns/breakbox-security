// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Diagnostics;

namespace BreakBox.Forge;

// The one real sandbox runner: spawn the process, write the player's bytes to its stdin, read its stdout
// as raw bytes, and if it outruns the wall clock, kill the whole process tree and say so. Both streams are
// drained on background tasks so a target that floods stdout (or the stderr nsjail logs) can never
// deadlock the stdin write or the timeout. This is the only code in the host that actually starts a
// process.
public sealed class SystemSandboxRunner : ISandboxRunner
{
    public SandboxOutcome Run(string file, IReadOnlyList<string> args, byte[] stdin, int wallClockMs)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {file}");

        // Drain both streams off-thread. stdout is the prize (the flag, or a binary leak); stderr is
        // nsjail's own chatter and is discarded. Reading the BaseStream keeps stdout byte-exact.
        using var stdout = new MemoryStream();
        var outPump = process.StandardOutput.BaseStream.CopyToAsync(stdout);
        var errPump = process.StandardError.BaseStream.CopyToAsync(Stream.Null);

        try
        {
            using var input = process.StandardInput.BaseStream;
            input.Write(stdin, 0, stdin.Length);
        }
        catch (IOException)
        {
            // the target may read only part of the payload and exit, closing the pipe under us; fine.
        }

        if (!process.WaitForExit(wallClockMs))
        {
            try { process.Kill(entireProcessTree: true); } catch { /* already gone */ }
            process.WaitForExit(1000);
            WaitQuietly(outPump, errPump);
            return new SandboxOutcome(process.HasExited ? process.ExitCode : -1, stdout.ToArray(), TimedOut: true);
        }

        WaitQuietly(outPump, errPump);
        return new SandboxOutcome(process.ExitCode, stdout.ToArray(), TimedOut: false);
    }

    // The process has exited (or been killed), so the pipes are closing; give the pumps a moment to flush
    // the last bytes, but never let a stuck pump hang the caller.
    private static void WaitQuietly(params Task[] pumps)
    {
        try { Task.WaitAll(pumps, 1000); } catch { /* best effort: the process is already gone */ }
    }
}
