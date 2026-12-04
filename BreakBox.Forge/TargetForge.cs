// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The forge end to end: a seed and a mitigation rung in, a compiled, attackable target out. It generates
// the vulnerable C, hands it to a compiler through the seam, and records everything the host and the
// exploit will need: the flag, the ELF, the win() address, the offset to the saved return address, and
// (from Phase 2 up) the offset to the canary the exploit must leak.
public sealed class TargetForge
{
    private readonly INativeCompiler _compiler;

    public TargetForge(INativeCompiler compiler) => _compiler = compiler;

    public ForgedTarget Build(string seed, string outputDir, Mitigation mitigation = Mitigation.None)
    {
        var target = VulnerableTargetGenerator.Generate(seed, mitigation);
        var compiled = _compiler.Compile(target, outputDir);
        return new ForgedTarget(
            seed,
            target.Flag,
            compiled.ElfPath,
            compiled.WinAddress,
            compiled.ReturnOffset,
            compiled.CanaryOffset,
            mitigation,
            compiled.GadgetAddresses ?? [],
            target.Recipe.WinArgs ?? [],
            compiled.MainReturnOffset);
    }
}

// A finished Level 5 target: the seed, its flag, the path to the ELF, the win() address to return to,
// the offset from the overflowed buffer to the saved return address, the offset to the canary (null
// until a canary is armed), which rung of the ladder was built, and from Phase 3 the resolved ROP gadget
// addresses and the magic arguments win() demands. On the PIE rung (Phase 4) WinAddress and
// GadgetAddresses are image offsets and MainReturnOffset is set, so the exploit can leak the base and
// turn them into runtime addresses; MainReturnOffset is null on the lower rungs.
public sealed record ForgedTarget(
    string Seed,
    string Flag,
    string ElfPath,
    ulong WinAddress,
    int ReturnOffset,
    int? CanaryOffset,
    Mitigation Mitigation,
    IReadOnlyList<ulong> GadgetAddresses,
    IReadOnlyList<ulong> WinArgs,
    int? MainReturnOffset = null);
