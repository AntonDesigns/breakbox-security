// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Linq;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// What the compiler wrapper OWNS, driven without a toolchain so it runs on any host: it must hand gcc
// the recipe's mitigation flags, read win()'s address out of nm, and fail loudly rather than return a
// half-built target when gcc rejects the source, nm fails, or win() is not in the binary. The real
// gcc-on-Linux proof lives in Ret2WinIntegrationTests; this pins the logic.
public class GccCompilerTests
{
    // A believable nm dump: one line per defined symbol, "<hex addr> T <name>".
    private const string NmWithWin = "0000000000401700 T main\n0000000000401865 T win\n";

    [Fact]
    public void Compile_passes_the_recipe_flags_to_gcc_and_returns_the_win_address()
    {
        var runner = new FakeProcessRunner((file, _) => file switch
        {
            "gcc" => new ProcessOutcome(0, "", ""),
            "nm" => new ProcessOutcome(0, NmWithWin, ""),
            _ => new ProcessOutcome(1, "", "unexpected call"),
        });
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        var compiled = new GccCompiler(runner).Compile(target, work.Root);

        Assert.Equal(0x401865UL, compiled.WinAddress);                 // the address nm reported for win()
        var gcc = runner.Calls.Single(c => c.File == "gcc");
        Assert.Contains("-fno-stack-protector", gcc.Args);            // the recipe's mitigations reach gcc
        Assert.Contains("-no-pie", gcc.Args);
        Assert.Contains("-static", gcc.Args);
    }

    [Fact]
    public void Compile_throws_when_gcc_rejects_the_source()
    {
        var runner = new FakeProcessRunner((file, _) =>
            file == "gcc" ? new ProcessOutcome(1, "", "error: not valid c") : new ProcessOutcome(0, NmWithWin, ""));
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }

    [Fact]
    public void Compile_throws_when_nm_fails()
    {
        var runner = new FakeProcessRunner((file, _) =>
            file == "nm" ? new ProcessOutcome(1, "", "nm: cannot read") : new ProcessOutcome(0, "", ""));
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }

    [Fact]
    public void Compile_throws_when_the_win_symbol_is_absent()
    {
        var runner = new FakeProcessRunner((file, _) => file switch
        {
            "gcc" => new ProcessOutcome(0, "", ""),
            "nm" => new ProcessOutcome(0, "0000000000401700 T main\n", ""),   // compiled clean, but no win()
            _ => new ProcessOutcome(1, "", ""),
        });
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }
}
