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

    // The same two behaviours proven on ANY host (Windows CI included) with the always-present `dotnet` muxer
    // and a per-OS long runner. The Linux SkippableFacts above stay the byte-exact proof with /bin/cat; these
    // keep the spawn-and-capture and the wall-clock kill covered where that toolchain is absent.
    [Fact]
    public void Run_spawns_a_real_process_captures_its_stdout_and_reports_the_exit_code()
    {
        // `dotnet --version` exists wherever these tests run and prints its version to stdout, so it exercises
        // the normal path: start the process, drain stdout off-thread, and return its bytes and a clean exit.
        var outcome = new SystemSandboxRunner().Run("dotnet", ["--version"], [], 30_000);

        Assert.False(outcome.TimedOut);
        Assert.Equal(0, outcome.ExitCode);
        Assert.NotEmpty(outcome.StdOut);
    }

    [Fact]
    public void Run_kills_a_long_process_that_outruns_the_wall_clock_on_any_host()
    {
        // A portable long runner: `ping -n 6` on Windows, `sleep` elsewhere, both well past the 500ms clock.
        var (file, args) = OperatingSystem.IsWindows()
            ? ("ping", (IReadOnlyList<string>)["-n", "6", "127.0.0.1"])
            : ("sleep", ["10"]);

        var start = Environment.TickCount64;
        var outcome = new SystemSandboxRunner().Run(file, args, [], 500);
        var elapsed = Environment.TickCount64 - start;

        Assert.True(outcome.TimedOut);
        Assert.True(elapsed < 5000, $"the long process should be killed fast, took {elapsed}ms");
    }
}
