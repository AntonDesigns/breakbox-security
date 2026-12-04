// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Text.RegularExpressions;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The generator is the pure half of the forge: a seed in, vulnerable C + a build recipe out, with no
// toolchain touched. These checks pin the three things the rest of Level 5 stands on: the flag is the
// seed's own secret, the C really overflows into a win() that prints that flag, and the recipe says
// "all mitigations off" so Phase 1 is a plain ret2win.
public class VulnerableTargetGeneratorTests
{
    [Fact]
    public void Flag_is_BR_wrapped_deterministic_and_seed_scoped()
    {
        var first = VulnerableTargetGenerator.Generate("alpha").Flag;
        var again = VulnerableTargetGenerator.Generate("alpha").Flag;
        var other = VulnerableTargetGenerator.Generate("bravo").Flag;

        Assert.Equal(first, again);                          // same seed, same flag
        Assert.NotEqual(first, other);                       // the flag is the seed's own secret
        Assert.Matches(new Regex(@"^BR\{[0-9a-f]{16}\}$"), first);
    }

    [Fact]
    public void Code_overflows_a_fixed_buffer_into_a_win_that_prints_the_flag()
    {
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Contains("void win(", target.Code);
        Assert.Contains(target.Flag, target.Code);                                   // win prints the flag
        Assert.Contains($"char buf[{target.Recipe.BufferSize}]", target.Code);
        Assert.Contains($"read(0, buf, {target.Recipe.ReadSize})", target.Code);     // the overflow
        Assert.True(target.Recipe.ReadSize > target.Recipe.BufferSize,
            "the read must be larger than the buffer, or nothing overflows");
    }

    [Fact]
    public void Recipe_records_the_layout_and_the_mitigations_off_flags()
    {
        var recipe = VulnerableTargetGenerator.Generate("alpha").Recipe;

        Assert.Equal(64, recipe.BufferSize);
        Assert.Equal("win", recipe.WinSymbol);
        Assert.Equal("vuln", recipe.VulnSymbol);
        Assert.Equal(Mitigation.None, recipe.Mitigation);             // Phase 1 is the bottom rung

        // Phase 1 is ret2win with every wall down; the recipe is the contract for that build. The stack
        // offsets are not here on purpose: the compiler reads them out of the real binary.
        Assert.Contains("-fno-stack-protector", recipe.CompileFlags);  // no canary
        Assert.Contains("execstack", recipe.CompileFlags);             // stack executable
        Assert.Contains("-no-pie", recipe.CompileFlags);               // win() at a fixed address
        Assert.Contains("-static", recipe.CompileFlags);               // self-contained ELF
    }
}
