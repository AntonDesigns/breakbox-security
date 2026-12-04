// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Linq;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// What the compiler wrapper OWNS, driven without a toolchain so it runs on any host: it must hand gcc
// the recipe's flags, read win()'s address out of nm, and read vuln()'s stack layout out of objdump
// (the return offset from the frame size, and the canary offset only when a canary is armed). It must
// fail loudly rather than return a half-built target. The real gcc-on-Linux proof lives in
// Ret2WinIntegrationTests / CanaryLeakIntegrationTests; this pins the logic.
public class GccCompilerTests
{
    private const string NmWithWin = "0000000000401700 T main\n0000000000401905 T win\n";

    // objdump -d output: vuln()'s prologue reserves the frame with one "sub $0xNN,%rsp".
    private static string ObjdumpWithFrame(string frameHex) =>
        $"""

        000000000040168a <main>:
          40168a:	endbr64
          40168e:	call   401943 <vuln>

        0000000000401943 <vuln>:
          401943:	endbr64
          401947:	push   %rbp
          401948:	mov    %rsp,%rbp
          40194b:	sub    $0x{frameHex},%rsp
          40194f:	lea    -0x{frameHex}(%rbp),%rax
          4019ca:	ret
        """;

    private static FakeProcessRunner Runner(string objdump, string nm = NmWithWin, int gccExit = 0) =>
        new((file, _) => file switch
        {
            "gcc" => new ProcessOutcome(gccExit, "", gccExit == 0 ? "" : "error: bad c"),
            "nm" => new ProcessOutcome(0, nm, ""),
            "objdump" => new ProcessOutcome(0, objdump, ""),
            _ => new ProcessOutcome(1, "", "unexpected call"),
        });

    [Fact]
    public void Compile_passes_the_recipe_flags_to_gcc_and_reads_win_and_return_offset()
    {
        var runner = Runner(ObjdumpWithFrame("40"));   // frame 0x40 = 64
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        var compiled = new GccCompiler(runner).Compile(target, work.Root);

        Assert.Equal(0x401905UL, compiled.WinAddress);
        Assert.Equal(64 + 8, compiled.ReturnOffset);     // frame size + the saved frame pointer
        Assert.Null(compiled.CanaryOffset);              // Phase 1 has no canary
        var gcc = runner.Calls.Single(c => c.File == "gcc");
        Assert.Contains("-fno-stack-protector", gcc.Args);
        Assert.Contains("-no-pie", gcc.Args);
        Assert.Contains("-static", gcc.Args);
    }

    [Fact]
    public void Compile_derives_the_canary_offset_when_a_canary_is_armed()
    {
        var runner = Runner(ObjdumpWithFrame("50"));     // frame 0x50 = 80 (canary grows the frame)
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha", Mitigation.Canary);

        var compiled = new GccCompiler(runner).Compile(target, work.Root);

        Assert.Equal(80 + 8, compiled.ReturnOffset);     // return address at frame + 8
        Assert.Equal(80 - 8, compiled.CanaryOffset);     // canary at rbp-8, i.e. frame - 8
        var gcc = runner.Calls.Single(c => c.File == "gcc");
        Assert.Contains("-fstack-protector-all", gcc.Args);
    }

    [Fact]
    public void Compile_resolves_the_planted_rop_gadgets_in_order()
    {
        const string nm = "0000000000401000 T main\n0000000000401905 T gadget_pop_rdi\n"
                        + "0000000000401907 T gadget_pop_rsi\n0000000000401909 T win\n";
        var runner = Runner(ObjdumpWithFrame("50"), nm: nm);
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha", Mitigation.Nx);

        var compiled = new GccCompiler(runner).Compile(target, work.Root);

        Assert.Equal(0x401909UL, compiled.WinAddress);
        Assert.Equal(new ulong[] { 0x401905, 0x401907 }, compiled.GadgetAddresses);  // in recipe order
        Assert.Equal(80 - 8, compiled.CanaryOffset);     // the canary is still in the frame on the NX rung
    }

    [Fact]
    public void Compile_reads_the_main_return_offset_for_a_pie_target()
    {
        const string objdump = """

            000000000000168a <main>:
              168a:  endbr64
              168e:  call   1943 <vuln>
              1693:  mov    $0x0,%eax
              1698:  ret

            0000000000001943 <vuln>:
              1943:  endbr64
              1947:  push   %rbp
              194b:  sub    $0x50,%rsp
              19ca:  ret
            """;
        const string nm = "000000000000168a T main\n0000000000001905 T gadget_pop_rdi\n"
                        + "0000000000001907 T gadget_pop_rsi\n0000000000001909 T win\n";
        var runner = Runner(objdump, nm: nm);
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha", Mitigation.AslrPie);

        var compiled = new GccCompiler(runner).Compile(target, work.Root);

        Assert.Equal(0x1693, compiled.MainReturnOffset);             // the instruction after "call vuln"
        Assert.Equal(80 + 8, compiled.ReturnOffset);
        Assert.Equal(new ulong[] { 0x1905, 0x1907 }, compiled.GadgetAddresses);
    }

    [Fact]
    public void Compile_throws_when_gcc_rejects_the_source()
    {
        var runner = Runner(ObjdumpWithFrame("40"), gccExit: 1);
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }

    [Fact]
    public void Compile_throws_when_win_is_absent()
    {
        var runner = Runner(ObjdumpWithFrame("40"), nm: "0000000000401700 T main\n");  // no win
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }

    [Fact]
    public void Compile_throws_when_the_vuln_frame_is_missing()
    {
        // valid-looking objdump, but vuln() has no frame prologue to read a size from.
        var runner = Runner("\n0000000000401943 <vuln>:\n  401943:\tendbr64\n  4019ca:\tret\n");
        using var work = new TempDir();
        var target = VulnerableTargetGenerator.Generate("alpha");

        Assert.Throws<InvalidOperationException>(() => new GccCompiler(runner).Compile(target, work.Root));
    }
}
