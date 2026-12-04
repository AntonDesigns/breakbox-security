// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The forge end to end, with the toolchain stubbed so it runs anywhere: it must generate the target for
// the requested rung, hand it to the compiler, and stitch the seed's flag together with the compiled
// ELF, win() address and the binary-derived offsets into one ForgedTarget. The real gcc proof is in the
// integration tests.
public class TargetForgeTests
{
    [Fact]
    public void Build_joins_the_generated_target_with_the_compiled_elf_and_layout()
    {
        var stub = new StubCompiler(new CompiledTarget("/out/target", 0x401905UL, 72, null));

        var forged = new TargetForge(stub).Build("alpha", "/out");

        var expected = VulnerableTargetGenerator.Generate("alpha");
        Assert.Equal("alpha", forged.Seed);
        Assert.Equal(expected.Flag, forged.Flag);                       // the seed's own flag is carried through
        Assert.Equal("/out/target", forged.ElfPath);
        Assert.Equal(0x401905UL, forged.WinAddress);                    // from the compiler
        Assert.Equal(72, forged.ReturnOffset);                          // the offset the exploit needs
        Assert.Null(forged.CanaryOffset);                               // Phase 1 has no canary
        Assert.Equal(Mitigation.None, forged.Mitigation);
        Assert.Equal("/out", stub.LastOutputDir);                       // it built into the directory we asked
    }

    [Fact]
    public void Build_carries_the_canary_offset_and_rung_when_a_canary_is_forged()
    {
        var stub = new StubCompiler(new CompiledTarget("/out/target", 0x401905UL, 88, 72));

        var forged = new TargetForge(stub).Build("alpha", "/out", Mitigation.Canary);

        Assert.Equal(88, forged.ReturnOffset);
        Assert.Equal(72, forged.CanaryOffset);                          // the canary the exploit must leak
        Assert.Equal(Mitigation.Canary, forged.Mitigation);
    }
}
