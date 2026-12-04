// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The real spawn, proven against real processes on Linux (the CI forge-native leg / WSL): it must pipe
// raw bytes to stdin, hand back raw stdout bytes (a pwn leak is binary, not text), and if the process
// outruns the wall clock it must kill it and say so rather than hang. The nsjail-specific argv is pinned
// separately in NsjailHostTests; this pins the runner itself with ordinary commands.
public class SystemSandboxRunnerTests
{
    [SkippableFact]
    public void Run_pipes_stdin_through_and_returns_the_raw_bytes_and_exit_code()
    {
        Skip.IfNot(OperatingSystem.IsLinux() && NativeTools.Available("cat"), "uses /bin/cat");

        // a null byte in the middle proves the roundtrip is byte-exact, not text that stops at the null
        var payload = new byte[] { 0x41, 0x42, 0x00, 0x43, 0x44 };

        var outcome = new SystemSandboxRunner().Run("/bin/cat", [], payload, 3000);

        Assert.False(outcome.TimedOut);
        Assert.Equal(0, outcome.ExitCode);
        Assert.Equal(payload, outcome.StdOut);
    }

    [SkippableFact]
    public void Run_kills_a_process_that_outruns_the_wall_clock()
    {
        Skip.IfNot(OperatingSystem.IsLinux() && NativeTools.Available("sleep"), "uses /bin/sleep");

        var start = Environment.TickCount64;
        var outcome = new SystemSandboxRunner().Run("/bin/sleep", ["10"], [], 500);
        var elapsed = Environment.TickCount64 - start;

        Assert.True(outcome.TimedOut);
        Assert.True(elapsed < 5000, $"a 10s sleep under a 500ms wall clock should be killed fast, took {elapsed}ms");
    }
}
