// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Security.Cryptography;
using System.Text;

namespace BreakBox.Forge;

// The pure half of the forge: a seed goes in, vulnerable C plus a build recipe come out, with no
// toolchain touched. It holds no state, so it is a static helper. Phase 1 is a plain ret2win, so the
// layout is fixed and every mitigation is off; the only thing the seed changes is the flag, which is
// that seed's own secret.
public static class VulnerableTargetGenerator
{
    private const int BufferSize = 64;
    private const int ReadSize = 256;            // deliberately larger than the buffer, so the read overflows
    private const string WinSymbol = "win";

    // Phase 1: no canary, an executable stack, no PIE (so win() sits at a fixed address), statically
    // linked so the served ELF is self-contained.
    private static readonly string[] Phase1Flags =
        ["-O0", "-fno-stack-protector", "-z", "execstack", "-no-pie", "-static"];

    public static VulnerableTarget Generate(string seed)
    {
        var flag = FlagFor(seed);
        var recipe = new ForgeRecipe(BufferSize, ReadSize, BufferSize + 8, WinSymbol, Phase1Flags);
        return new VulnerableTarget(seed, flag, BuildCode(flag, recipe), recipe);
    }

    // The flag is a stable 16 hex digits of the seed's SHA-256, wrapped BR{...}: same seed, same flag;
    // a different seed, a different flag, so no two downloads ever share an answer.
    private static string FlagFor(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return $"BR{{{Convert.ToHexStringLower(hash)[..16]}}}";
    }

    // win() prints the flag with write(), a raw syscall that needs no stack alignment, so a plain
    // ret2win never trips on an SSE instruction. vuln() is the planted bug: an unbounded read into a
    // fixed buffer overflows past the saved frame pointer and onto the return address.
    private static string BuildCode(string flag, ForgeRecipe recipe) =>
        $$"""
        #include <unistd.h>

        void {{recipe.WinSymbol}}(void) { write(1, "{{flag}}\n", {{flag.Length + 1}}); _exit(0); }

        void vuln(void) { char buf[{{recipe.BufferSize}}]; read(0, buf, {{recipe.ReadSize}}); }

        int main(void) { vuln(); return 0; }

        """;
}
