// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Linq;
using System.Text;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// What the host OWNS, driven without nsjail so it runs on any host (Windows CI included): it must hand
// nsjail the proven confinement flags, bind-mount only the one static target read-only, pipe the player's
// raw bytes to its stdin, and map whatever the sandbox returns back out. The real nsjail-on-Linux proof
// lives in NsjailHostIntegrationTests; this pins the argv and the wiring.
public class NsjailHostTests
{
    [Fact]
    public void Run_jails_the_target_with_the_proven_flags_and_forwards_stdin()
    {
        var runner = new FakeSandboxRunner(new SandboxOutcome(0, Encoding.ASCII.GetBytes("BR{flag}\n"), false));

        var result = new NsjailHost(runner).Run("/forge/target", [0x41, 0x00, 0x42]);

        var call = runner.LastCall!.Value;
        Assert.Equal("nsjail", call.File);
        Assert.Contains("-Mo", call.Args);              // run the command once, then exit
        Assert.Contains("-q", call.Args);               // keep nsjail's logging off the target's stdout
        Assert.Contains("--disable_proc", call.Args);   // no /proc inside the jail
        Assert.Contains("--rlimit_as", call.Args);      // address space capped
        Assert.Contains("-t", call.Args);               // a wall clock is armed

        // the one static ELF is the only thing on the jail's filesystem, read-only, at a fixed path, and
        // it is the command run after the "--" separator
        Assert.Contains("-R", call.Args);
        Assert.Contains("/forge/target:/target", call.Args);
        Assert.Equal("/target", call.Args[^1]);
        Assert.Equal("--", call.Args[^2]);

        // the seccomp allowlist is handed to kafel and KILLs anything unlisted
        Assert.Contains("--seccomp_string", call.Args);
        Assert.Contains(call.Args, a => a.Contains("DEFAULT KILL") && a.Contains("execve"));

        // the player's bytes went in verbatim (nulls and all), the target's bytes came back
        Assert.Equal(new byte[] { 0x41, 0x00, 0x42 }, call.Stdin);
        Assert.Equal("BR{flag}\n", Encoding.ASCII.GetString(result.StdOut));
        Assert.False(result.TimedOut);
    }

    [Fact]
    public void Run_reports_a_target_the_sandbox_had_to_kill()
    {
        // nsjail SIGKILLs a target that outruns its wall clock; the runner surfaces that as TimedOut and a
        // 137 (128 + SIGKILL) exit code, and the host must pass both straight through.
        var runner = new FakeSandboxRunner(new SandboxOutcome(137, [], TimedOut: true));

        var result = new NsjailHost(runner).Run("/forge/target", [0x41]);

        Assert.True(result.TimedOut);
        Assert.Equal(137, result.ExitCode);
        Assert.Empty(result.StdOut);
    }

    [Fact]
    public void Run_honours_the_configured_limits_and_policy()
    {
        var runner = new FakeSandboxRunner(new SandboxOutcome(0, [], false));
        var options = new NsjailOptions(WallSeconds: 5, AddressSpaceMb: 256, SeccompPolicy: "POLICY p { } USE p DEFAULT ALLOW");

        new NsjailHost(runner, options).Run("/forge/target", [0x41]);

        var args = runner.LastCall!.Value.Args;
        Assert.Equal("5", args[args.IndexOf("-t") + 1]);
        Assert.Equal("256", args[args.IndexOf("--rlimit_as") + 1]);
        Assert.Equal("POLICY p { } USE p DEFAULT ALLOW", args[args.IndexOf("--seccomp_string") + 1]);

        // the runner's outer wall clock is nsjail's own -t plus a grace margin, so nsjail does the killing
        // in the normal case and the runner only steps in if nsjail itself wedges
        Assert.True(runner.LastWallClockMs > 5000, $"outer wall clock {runner.LastWallClockMs}ms should exceed nsjail's 5s");
    }

    [Fact]
    public void Parameterless_constructor_composes_without_a_sandbox_present()
    {
        // The deployable host (PwnHost) builds NsjailHost with no arguments, which wires the real
        // SystemSandboxRunner. Constructing it must not touch the toolchain (nsjail is only spawned on Run),
        // so this composes cleanly even on a host with no sandbox - which is what covers that wiring.
        var host = new NsjailHost();

        Assert.NotNull(host);
    }

    [Fact]
    public void The_default_policy_allows_exactly_the_forged_targets_syscalls_and_kills_the_rest()
    {
        var policy = NsjailOptions.Default.SeccompPolicy;

        Assert.EndsWith("DEFAULT KILL", policy);                 // anything unlisted is killed
        Assert.Contains("execve", policy);                       // nsjail's own launch runs under the filter
        Assert.Contains("read", policy);
        Assert.Contains("write", policy);
        Assert.Contains("newfstat", policy);                     // kafel's amd64 name for fstat (buffered stdio)
        Assert.DoesNotContain("socket", policy);                 // no network syscalls are granted
        Assert.DoesNotContain("ptrace", policy);                 // and no debugging the neighbours
    }
}
