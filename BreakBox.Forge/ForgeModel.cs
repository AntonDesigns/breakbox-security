// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The rungs of the mitigation ladder, the "insane" of Level 5. Each rung arms one more compiler/loader
// wall on the SAME vulnerable program, and each wall kills the previous exploit, so the player climbs
// from a one-line return overwrite to a full leak-and-ROP chain. The value is the highest wall armed;
// every rung implies the ones below it (Nx has a canary too, AslrPie has NX and a canary too).
public enum Mitigation
{
    None = 1,       // Phase 1: everything off, a plain ret2win
    Canary = 2,     // Phase 2: a stack canary, so the overflow must leak it first
    Nx = 3,         // Phase 3: a non-executable stack, so the exploit must be ROP
    AslrPie = 4,    // Phase 4: ASLR + PIE, so the exploit must leak an address, then ROP
}

// The build contract the generator writes and the compiler reads: how big the buffer is, the size of
// the overflowing read, which function is the bug and which is the prize, the rung being armed, and the
// exact compiler flags. The stack OFFSETS are deliberately NOT here: they depend on how the compiler
// lays out the frame, so the compiler reads them back out of the real binary (see CompiledTarget).
//
// GadgetSymbols and WinArgs appear from Phase 3 up. When NX forces a ROP exploit, the generator plants a
// small gadget table (pop rdi; ret and pop rsi; ret) at named symbols so every per-seed binary is
// solvable by the same chain, and win() only reveals the flag when called with two per-seed magic
// arguments. The compiler resolves the gadget symbols to real addresses; the magic values are known at
// generation time. Both are empty for the lower rungs.
public sealed record ForgeRecipe(
    int BufferSize,
    int ReadSize,
    string WinSymbol,
    string VulnSymbol,
    Mitigation Mitigation,
    IReadOnlyList<string> CompileFlags,
    IReadOnlyList<string>? GadgetSymbols = null,
    IReadOnlyList<ulong>? WinArgs = null);

// A generated target before it is compiled: the seed it came from, that seed's flag, the vulnerable C
// source, and the recipe to build and attack it.
public sealed record VulnerableTarget(
    string Seed,
    string Flag,
    string Code,
    ForgeRecipe Recipe);
