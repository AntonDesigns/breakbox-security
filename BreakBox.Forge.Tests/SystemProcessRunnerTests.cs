// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The real runner is the one piece of the forge that actually spawns a process, so it is proven against
// a real one. dotnet is on PATH wherever these tests build, on every OS, so it is the portable stand-in
// for gcc: run it, and the runner must report a clean exit and capture what it printed.
public class SystemProcessRunnerTests
{
    [Fact]
    public void Runs_a_real_process_and_captures_its_exit_code_and_output()
    {
        var outcome = new SystemProcessRunner().Run("dotnet", ["--version"]);

        Assert.Equal(0, outcome.ExitCode);
        Assert.False(string.IsNullOrWhiteSpace(outcome.StdOut));   // it captured what dotnet printed
    }
}
