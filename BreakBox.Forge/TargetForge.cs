// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The forge end to end: a seed in, a compiled, attackable target out. It generates the vulnerable C,
// hands it to a compiler through the seam, and records everything the host and the exploit will need,
// the flag, the ELF, the win() address and the offset to the saved return address.
public sealed class TargetForge
{
    private readonly VulnerableTargetGenerator _generator;
    private readonly INativeCompiler _compiler;

    public TargetForge(INativeCompiler compiler)
        : this(new VulnerableTargetGenerator(), compiler)
    {
    }

    public TargetForge(VulnerableTargetGenerator generator, INativeCompiler compiler)
    {
        _generator = generator;
        _compiler = compiler;
    }

    public ForgedTarget Build(string seed, string outputDir)
    {
        var target = _generator.Generate(seed);
        var compiled = _compiler.Compile(target, outputDir);
        return new ForgedTarget(
            seed,
            target.Flag,
            compiled.ElfPath,
            compiled.WinAddress,
            target.Recipe.ReturnOffset);
    }
}

// A finished Level 5 target: the seed, its flag, the path to the ELF, the win() address to return to,
// and the offset from the overflowed buffer to the saved return address.
public sealed record ForgedTarget(
    string Seed,
    string Flag,
    string ElfPath,
    ulong WinAddress,
    int ReturnOffset);
