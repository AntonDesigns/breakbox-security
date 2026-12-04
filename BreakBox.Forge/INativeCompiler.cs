// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The seam between the pure generator and a real toolchain: hand it a generated target and an output
// directory, get back the compiled ELF and the layout the exploit needs. Keeping the compiler behind an
// interface is the same build-then-break shape the rest of BreakBox already uses, and it lets everything
// above the seam stay toolchain-agnostic.
public interface INativeCompiler
{
    CompiledTarget Compile(VulnerableTarget target, string outputDir);
}

// What the compiler hands back, read from the REAL binary, not guessed: where the ELF landed, the
// address of win() (the prize), the distance from the overflowed buffer to the saved return address,
// and, when a canary is armed, the distance from the buffer to the canary that the exploit must leak
// and replay. CanaryOffset is null when no canary is in the frame. From Phase 3 up, GadgetAddresses are
// the resolved addresses of the planted ROP gadgets, in the order the recipe named them; it is empty on
// the lower rungs. On a PIE binary (Phase 4) win() and the gadgets are IMAGE OFFSETS, not absolute
// addresses, and MainReturnOffset is the image offset of vuln()'s saved return address, which the
// exploit leaks and subtracts to recover the randomised base. MainReturnOffset is null off the PIE rung.
public sealed record CompiledTarget(
    string ElfPath,
    ulong WinAddress,
    int ReturnOffset,
    int? CanaryOffset,
    IReadOnlyList<ulong>? GadgetAddresses = null,
    int? MainReturnOffset = null);
