// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Security.Cryptography;
using System.Text;

namespace BreakBox.Forge;

// The pure half of the forge: a seed and a mitigation rung go in, vulnerable C plus a build recipe come
// out, with no toolchain touched. It holds no state, so it is a static helper. The seed only ever
// changes the flag (that seed's own secret); the rung decides which wall is armed and therefore which
// shape the vulnerable program takes.
public static class VulnerableTargetGenerator
{
    private const int BufferSize = 64;
    private const int ReadSize = 256;            // deliberately larger than the buffer, so the read overflows
    private const string WinSymbol = "win";
    private const string VulnSymbol = "vuln";

    public static VulnerableTarget Generate(string seed, Mitigation mitigation = Mitigation.None)
    {
        var flag = FlagFor(seed);
        var recipe = new ForgeRecipe(BufferSize, ReadSize, WinSymbol, VulnSymbol, mitigation, FlagsFor(mitigation));
        return new VulnerableTarget(seed, flag, BuildCode(flag, recipe), recipe);
    }

    // The flag is a stable 16 hex digits of the seed's SHA-256, wrapped BR{...}: same seed, same flag;
    // a different seed, a different flag, so no two downloads ever share an answer.
    private static string FlagFor(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return $"BR{{{Convert.ToHexStringLower(hash)[..16]}}}";
    }

    // Each rung keeps the ones below it and arms one more wall. Phase 1 is everything off. Phase 2 swaps
    // the disabled canary for -fstack-protector-all; the rest stays, because ret2win still works once the
    // canary is leaked, so the canary is the only new obstacle.
    private static string[] FlagsFor(Mitigation mitigation) => mitigation switch
    {
        Mitigation.None => ["-O0", "-fno-stack-protector", "-z", "execstack", "-no-pie", "-static"],
        Mitigation.Canary => ["-O0", "-fstack-protector-all", "-z", "execstack", "-no-pie", "-static"],
        _ => throw new NotSupportedException($"mitigation rung {mitigation} is not built yet"),
    };

    private static string BuildCode(string flag, ForgeRecipe recipe) => recipe.Mitigation switch
    {
        Mitigation.None => BuildPlainCode(flag, recipe),
        Mitigation.Canary => BuildCanaryCode(flag, recipe),
        _ => throw new NotSupportedException($"mitigation rung {recipe.Mitigation} is not built yet"),
    };

    // Phase 1: win() prints the flag with write(), a raw-ish syscall wrapper that needs no stack
    // alignment, so a plain ret2win never trips on an SSE instruction. vuln() is the planted bug: an
    // unbounded read into a fixed buffer overflows past the saved frame pointer and onto the return.
    private static string BuildPlainCode(string flag, ForgeRecipe recipe) =>
        $$"""
        #include <unistd.h>

        void {{recipe.WinSymbol}}(void) { write(1, "{{flag}}\n", {{flag.Length + 1}}); _exit(0); }

        void {{recipe.VulnSymbol}}(void) { char buf[{{recipe.BufferSize}}]; read(0, buf, {{recipe.ReadSize}}); }

        int main(void) { {{recipe.VulnSymbol}}(); return 0; }

        """;

    // Phase 2: the same bug, but the canary now aborts a straight overflow. vuln() reads, echoes the
    // buffer back with printf("%s"), then reads again. That echo is the leak primitive: the attacker
    // fills exactly up to the canary and clobbers only its null least-significant byte, so the echo runs
    // on into the 7 secret bytes; they replay the recovered canary in the second read, keep it intact,
    // and only then overwrite the return address. This is the first exploit that needs a conversation.
    private static string BuildCanaryCode(string flag, ForgeRecipe recipe) =>
        $$"""
        #include <unistd.h>
        #include <stdio.h>

        void {{recipe.WinSymbol}}(void) { write(1, "{{flag}}\n", {{flag.Length + 1}}); _exit(0); }

        void {{recipe.VulnSymbol}}(void) {
            char buf[{{recipe.BufferSize}}];
            read(0, buf, {{recipe.ReadSize}});
            printf("%s", buf);
            fflush(stdout);
            read(0, buf, {{recipe.ReadSize}});
        }

        int main(void) { setvbuf(stdout, 0, _IONBF, 0); {{recipe.VulnSymbol}}(); return 0; }

        """;
}
