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
    // Hoisted so the Nx assertion does not allocate a fresh array on every call (CA1861); these are the
    // two gadget symbols the ROP rung plants, in order.
    private static readonly string[] ExpectedGadgetSymbols = ["gadget_pop_rdi", "gadget_pop_rsi"];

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

    [Fact]
    public void Nx_rung_arms_noexecstack_plants_gadgets_and_demands_two_magic_args()
    {
        var t = VulnerableTargetGenerator.Generate("alpha", Mitigation.Nx);

        Assert.Equal(Mitigation.Nx, t.Recipe.Mitigation);
        Assert.Contains("noexecstack", t.Recipe.CompileFlags);           // NX on: the stack can't execute
        Assert.DoesNotContain("execstack", t.Recipe.CompileFlags);       // not the Phase 1/2 executable stack
        Assert.Contains("-fstack-protector-all", t.Recipe.CompileFlags); // the canary stays (cumulative)

        Assert.Equal(ExpectedGadgetSymbols, t.Recipe.GadgetSymbols);
        Assert.Equal(2, t.Recipe.WinArgs!.Count);

        // the planted gadget table and the two-argument, magic-checking win() are in the source
        Assert.Contains("gadget_pop_rdi: pop %rdi; ret", t.Code);
        Assert.Contains("gadget_pop_rsi: pop %rsi; ret", t.Code);
        Assert.Contains("unsigned long a, unsigned long b", t.Code);
        Assert.Contains($"0x{t.Recipe.WinArgs![0]:x16}UL", t.Code);      // magic1 baked into win()'s check
        Assert.Contains($"0x{t.Recipe.WinArgs![1]:x16}UL", t.Code);      // magic2
    }

    [Fact]
    public void Magic_arguments_are_deterministic_and_seed_scoped()
    {
        var a = VulnerableTargetGenerator.Generate("alpha", Mitigation.Nx).Recipe.WinArgs!;
        var again = VulnerableTargetGenerator.Generate("alpha", Mitigation.Nx).Recipe.WinArgs!;
        var other = VulnerableTargetGenerator.Generate("bravo", Mitigation.Nx).Recipe.WinArgs!;

        Assert.Equal(a, again);       // same seed, same magics
        Assert.NotEqual(a, other);    // the magics are the seed's own secret
    }

    [Fact]
    public void AslrPie_rung_builds_static_pie_and_leaks_with_a_fixed_length_write()
    {
        var t = VulnerableTargetGenerator.Generate("alpha", Mitigation.AslrPie);

        Assert.Equal(Mitigation.AslrPie, t.Recipe.Mitigation);
        Assert.Contains("-static-pie", t.Recipe.CompileFlags);           // position-independent image
        Assert.Contains("-fPIE", t.Recipe.CompileFlags);
        Assert.DoesNotContain("-no-pie", t.Recipe.CompileFlags);
        Assert.Contains("noexecstack", t.Recipe.CompileFlags);           // NX still on
        Assert.Contains("-fstack-protector-all", t.Recipe.CompileFlags); // canary still on

        // the leak is now a fixed-length over-read, not the printf("%s") canary trick, so it hands back a
        // saved return address (to defeat PIE) as well as the canary
        Assert.Contains($"write(1, buf, {t.Recipe.ReadSize})", t.Code);
        Assert.DoesNotContain("printf", t.Code);
        Assert.Contains("gadget_pop_rdi: pop %rdi; ret", t.Code);        // gadgets still planted for the ROP
        Assert.Equal(2, t.Recipe.WinArgs!.Count);
    }

    [Fact]
    public void Study_copy_hides_the_real_flag_but_keeps_the_exploit_identical()
    {
        var real = VulnerableTargetGenerator.Generate("alpha", Mitigation.Nx);
        var study = VulnerableTargetGenerator.GenerateStudyCopy("alpha", Mitigation.Nx);

        // the real flag never appears in the study source, so `strings` on the download reveals nothing;
        // the placeholder is the same length, which keeps the compiled layout byte-identical
        Assert.DoesNotContain(real.Flag, study.Code, StringComparison.Ordinal);
        Assert.NotEqual(real.Flag, study.Flag);
        Assert.Equal(real.Flag.Length, study.Flag.Length);

        // everything the exploit depends on is unchanged: the recipe, the seed, and - crucially - the
        // per-seed magic arguments, because those are the puzzle the player reverses, not the secret proof
        Assert.Equal(real.Seed, study.Seed);
        Assert.Equal(real.Recipe.Mitigation, study.Recipe.Mitigation);
        Assert.Equal(real.Recipe.BufferSize, study.Recipe.BufferSize);
        Assert.Equal(real.Recipe.CompileFlags, study.Recipe.CompileFlags);
        Assert.Equal(real.Recipe.WinArgs, study.Recipe.WinArgs);
        Assert.Contains($"0x{real.Recipe.WinArgs![0]:x16}UL", study.Code);   // the real magics are still baked in
    }
}
