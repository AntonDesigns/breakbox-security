// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The seam between the pure generator and a real toolchain: hand it a generated target and an output
// directory, get back the compiled ELF and the runtime address of its win() symbol. Keeping the
// compiler behind an interface is the same build-then-break shape the rest of BreakBox already uses,
// and it lets everything above the seam stay toolchain-agnostic.
public interface INativeCompiler
{
    CompiledTarget Compile(VulnerableTarget target, string outputDir);
}

// What the compiler hands back: where the ELF landed, and the address the exploit must return to.
public sealed record CompiledTarget(string ElfPath, ulong WinAddress);
