// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The build contract that both the compiler and the exploit read: how big the buffer is, how far it is
// from the buffer to the saved return address, which symbol is the prize, and the exact compiler flags.
// Phase 1 leaves every wall down; later phases tighten this recipe one mitigation at a time.
public sealed record ForgeRecipe(
    int BufferSize,
    int ReadSize,
    int ReturnOffset,
    string WinSymbol,
    IReadOnlyList<string> CompileFlags);

// A generated target before it is compiled: the seed it came from, that seed's flag, the vulnerable C
// source, and the recipe to build and attack it.
public sealed record VulnerableTarget(
    string Seed,
    string Flag,
    string Code,
    ForgeRecipe Recipe);
