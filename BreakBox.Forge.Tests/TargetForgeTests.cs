// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The forge end to end, with the toolchain stubbed so it runs anywhere: it must generate the target
// from the seed, hand it to the compiler, and stitch the seed's flag together with the compiled ELF,
// win() address and the return offset into one ForgedTarget. The real gcc proof is the integration test.
public class TargetForgeTests
{
    [Fact]
    public void Build_joins_the_generated_target_with_the_compiled_elf()
    {
        var stub = new StubCompiler(new CompiledTarget("/out/target", 0x401865UL));

        var forged = new TargetForge(stub).Build("alpha", "/out");

        var expected = VulnerableTargetGenerator.Generate("alpha");
        Assert.Equal("alpha", forged.Seed);
        Assert.Equal(expected.Flag, forged.Flag);                       // the seed's own flag is carried through
        Assert.Equal("/out/target", forged.ElfPath);
        Assert.Equal(0x401865UL, forged.WinAddress);                    // from the compiler
        Assert.Equal(expected.Recipe.ReturnOffset, forged.ReturnOffset); // the offset the exploit needs
        Assert.Equal("/out", stub.LastOutputDir);                       // it built into the directory we asked
    }
}
