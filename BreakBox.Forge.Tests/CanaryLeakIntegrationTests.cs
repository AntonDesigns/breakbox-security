// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The honest proof of Phase 2: with a stack canary armed, a straight ret2win now DIES in
// __stack_chk_fail, and the only way through is the conversation the design calls for: leak the canary,
// replay it so it stays intact, THEN overwrite the return address with &win. This compiles a real
// canaried ELF and carries out that exact two-stage exploit. Linux + gcc + binutils only, so it skips
// elsewhere.
public class CanaryLeakIntegrationTests
{
    private static bool NativeHostReady() =>
        OperatingSystem.IsLinux() && NativeTools.Available("gcc", "nm", "objdump");

    [SkippableFact]
    [Trait("native", "gcc")]
    public void A_straight_ret2win_is_killed_by_the_canary()
    {
        Skip.IfNot(NativeHostReady(), "needs a Linux host with gcc + nm + objdump");
        using var work = new TempDir();

        var t = new TargetForge(new GccCompiler()).Build("seed-canary", work.Root, Mitigation.Canary);

        // the Phase 1 payload: fill to the return address and overwrite it with &win, canary ignored.
        var naive = new byte[t.ReturnOffset + 8];
        Array.Fill(naive, (byte)'A', 0, t.ReturnOffset);
        Pwn.P64(t.WinAddress).CopyTo(naive, t.ReturnOffset);

        var (output, exitCode) = Pwn.RunOnce(t.ElfPath, naive);
        Assert.DoesNotContain(t.Flag, output);     // the canary caught the smash, win() never ran
        Assert.NotEqual(0, exitCode);              // __stack_chk_fail aborts the process (SIGABRT)
    }

    [SkippableFact]
    [Trait("native", "gcc")]
    public void Leaking_the_canary_then_replaying_it_reaches_win()
    {
        Skip.IfNot(NativeHostReady(), "needs a Linux host with gcc + nm + objdump");
        using var work = new TempDir();

        var t = new TargetForge(new GccCompiler()).Build("seed-canary", work.Root, Mitigation.Canary);
        Assert.NotNull(t.CanaryOffset);

        // Phase 2's return section is just the address of win().
        var won = Pwn.LeakReplayExploit(t, Pwn.P64(t.WinAddress));

        Assert.True(won, "the leak-and-replay exploit should reach win() and print the flag");
    }
}
