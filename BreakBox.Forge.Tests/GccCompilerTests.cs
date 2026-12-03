// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The compiler wrapper has to fail loudly, not hand back a half-built target: if gcc rejects the
// source, or the win() symbol is not in the binary, that is a broken forge and must throw.
public class GccCompilerTests
{
    [SkippableFact]
    [Trait("native", "gcc")]
    public void Throws_when_gcc_rejects_the_source()
    {
        Skip.IfNot(NativeTools.Available("gcc", "nm"), "needs gcc + nm (a Linux build host)");
        using var work = new TempDir();

        var broken = new VulnerableTarget(
            "seed", "BR{x}", "this is not valid c at all\n",
            new ForgeRecipe(64, 256, 72, "win", ["-no-pie", "-static"]));

        Assert.Throws<InvalidOperationException>(() => new GccCompiler().Compile(broken, work.Root));
    }

    [SkippableFact]
    [Trait("native", "gcc")]
    public void Throws_when_the_win_symbol_is_absent()
    {
        Skip.IfNot(NativeTools.Available("gcc", "nm"), "needs gcc + nm (a Linux build host)");
        using var work = new TempDir();

        // valid C that compiles cleanly but has no win(), so reading its address must fail.
        var noWin = new VulnerableTarget(
            "seed", "BR{x}", "int main(void){ return 0; }\n",
            new ForgeRecipe(64, 256, 72, "win", ["-no-pie", "-static"]));

        Assert.Throws<InvalidOperationException>(() => new GccCompiler().Compile(noWin, work.Root));
    }
}
