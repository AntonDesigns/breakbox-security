// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Text;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The real proof that the study copy is safe to hand out AND faithful: compiled on Linux, it must have the
// exact same exploit-relevant layout as the real target (so an exploit built against the download lands on
// the hosted instance unchanged), yet the seed's real flag must be nowhere in its bytes. This is what lets
// the player reverse and pwn offline while the real flag stays only in the hosted copy.
public class StudyCopyIntegrationTests
{
    [SkippableTheory]
    [InlineData(Mitigation.None)]
    [InlineData(Mitigation.Nx)]
    public void Study_copy_matches_the_real_layout_but_never_carries_the_real_flag(Mitigation mitigation)
    {
        Skip.IfNot(
            OperatingSystem.IsLinux() && NativeTools.Available("gcc", "nm", "objdump"),
            "needs the gcc toolchain (the Linux CI leg / WSL)");

        using var realDir = new TempDir();
        using var studyDir = new TempDir();
        var compiler = new GccCompiler();

        var real = VulnerableTargetGenerator.Generate("level5-pub", mitigation);
        var study = VulnerableTargetGenerator.GenerateStudyCopy("level5-pub", mitigation);
        var realC = compiler.Compile(real, realDir.Root);
        var studyC = compiler.Compile(study, studyDir.Root);

        // identical layout: the addresses and offsets the exploit is built on are the same in both
        Assert.Equal(realC.WinAddress, studyC.WinAddress);
        Assert.Equal(realC.ReturnOffset, studyC.ReturnOffset);
        Assert.Equal(realC.CanaryOffset, studyC.CanaryOffset);
        Assert.Equal(realC.GadgetAddresses, studyC.GadgetAddresses);

        // but the real flag is nowhere in the study binary (this is `strings` over the raw bytes), while
        // the placeholder is
        var studyBytes = Encoding.ASCII.GetString(File.ReadAllBytes(studyC.ElfPath));
        Assert.DoesNotContain(real.Flag, studyBytes, StringComparison.Ordinal);
        Assert.Contains(study.Flag, studyBytes, StringComparison.Ordinal);
    }
}
