// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Security.Cryptography;
using System.Text;

namespace BreakBox.Forge;

// The pure half of the forge: a seed and a mitigation rung go in, vulnerable C plus a build recipe come
// out, with no toolchain touched. It holds no state, so it is a static helper. The seed decides the
// secrets (the flag, and from Phase 3 the two magic arguments); the rung decides which wall is armed and
// therefore which shape the vulnerable program takes.
public static class VulnerableTargetGenerator
{
    private const int BufferSize = 64;
    private const int ReadSize = 256;            // deliberately larger than the buffer, so the read overflows
    private const string WinSymbol = "win";
    private const string VulnSymbol = "vuln";
    private static readonly string[] RopGadgetSymbols = ["gadget_pop_rdi", "gadget_pop_rsi"];

    // The study copy's flag body: a fixed marker exactly as wide as the 16 hex digits of a real flag, so
    // the placeholder flag "BR{studyplaceholder}" is the same length as a real one and the compiled binary
    // is byte-identical except for those bytes.
    private const string PlaceholderBody = "studyplaceholder";

    public static VulnerableTarget Generate(string seed, Mitigation mitigation = Mitigation.None) =>
        Build(seed, mitigation, FlagFor(seed));

    // The copy a player downloads to develop their exploit offline. It is byte-for-byte the real target
    // except the flag string, which becomes a fixed-length placeholder, so `strings` on the download
    // reveals nothing: the real flag lives only in the hosted instance. The placeholder is the same length
    // as the real flag, which keeps the layout - and therefore every address and offset the exploit
    // depends on - identical, so an exploit built against the study copy lands on the hosted one unchanged.
    // The per-seed magic arguments are KEPT (they are the puzzle the player reverses, not the secret proof).
    public static VulnerableTarget GenerateStudyCopy(string seed, Mitigation mitigation = Mitigation.None) =>
        Build(seed, mitigation, PlaceholderFlag());

    private static VulnerableTarget Build(string seed, Mitigation mitigation, string flag)
    {
        var winArgs = mitigation >= Mitigation.Nx ? MagicsFor(seed) : null;
        var gadgets = mitigation >= Mitigation.Nx ? RopGadgetSymbols : null;
        var recipe = new ForgeRecipe(
            BufferSize, ReadSize, WinSymbol, VulnSymbol, mitigation, FlagsFor(mitigation), gadgets, winArgs);
        return new VulnerableTarget(seed, flag, BuildCode(flag, recipe), recipe);
    }

    private static string PlaceholderFlag() => $"BR{{{PlaceholderBody}}}";

    // The flag is a stable 16 hex digits of the seed's SHA-256, wrapped BR{...}: same seed, same flag;
    // a different seed, a different flag, so no two downloads ever share an answer.
    private static string FlagFor(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return $"BR{{{Convert.ToHexStringLower(hash)[..16]}}}";
    }

    // The two magic arguments win() checks (Phase 3). Taken from a different slice of the seed hash than
    // the flag, so they are the seed's own secret and the player has to reverse the binary to find them.
    private static ulong[] MagicsFor(string seed)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(seed));
        return [BitConverter.ToUInt64(hash, 16), BitConverter.ToUInt64(hash, 24)];
    }

    // Each rung keeps the ones below it and arms one more wall. Phase 1 is everything off. Phase 2 swaps
    // the disabled canary for -fstack-protector-all. Phase 3 then turns the stack non-executable
    // (-z noexecstack), which is what forces the exploit to become ROP rather than a stack return.
    private static string[] FlagsFor(Mitigation mitigation) => mitigation switch
    {
        Mitigation.None => ["-O0", "-fno-stack-protector", "-z", "execstack", "-no-pie", "-static"],
        Mitigation.Canary => ["-O0", "-fstack-protector-all", "-z", "execstack", "-no-pie", "-static"],
        Mitigation.Nx => ["-O0", "-fstack-protector-all", "-z", "noexecstack", "-no-pie", "-static"],
        // -static-pie builds a self-contained but position-independent image, so ASLR randomises every
        // address each run on top of the canary and NX.
        Mitigation.AslrPie => ["-O0", "-fstack-protector-all", "-z", "noexecstack", "-static-pie", "-fPIE"],
        _ => throw new NotSupportedException($"mitigation rung {mitigation} is not built yet"),
    };

    private static string BuildCode(string flag, ForgeRecipe recipe) => recipe.Mitigation switch
    {
        Mitigation.None => BuildPlainCode(flag, recipe),
        Mitigation.Canary => BuildCanaryCode(flag, recipe),
        Mitigation.Nx => BuildNxCode(flag, recipe),
        Mitigation.AslrPie => BuildAslrPieCode(flag, recipe),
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

    // Phase 3: canary plus a non-executable stack, so a straight return is useless and the exploit must
    // be ROP. win() now only reveals the flag for two per-seed magic arguments, which have to arrive in
    // rdi and rsi, so the chain is pop rdi -> magic1 -> pop rsi -> magic2 -> win. A small gadget table is
    // planted at known symbols so the chain is guaranteed to exist whatever the libc build offers.
    private static string BuildNxCode(string flag, ForgeRecipe recipe)
    {
        // By the NX rung the recipe always carries its two win arguments (Build sets them for every rung at
        // or above Nx), so I assert that invariant once here instead of leaning on the null-forgiving operator.
        var magics = recipe.WinArgs ?? throw new InvalidOperationException("an NX target must carry its win arguments");
        var magic1 = magics[0];
        var magic2 = magics[1];
        return $$"""
        #include <unistd.h>
        #include <stdio.h>

        __asm__(
        ".text\n"
        ".globl gadget_pop_rdi\n"
        "gadget_pop_rdi: pop %rdi; ret\n"
        ".globl gadget_pop_rsi\n"
        "gadget_pop_rsi: pop %rsi; ret\n"
        );

        void {{recipe.WinSymbol}}(unsigned long a, unsigned long b) {
            if (a == 0x{{magic1:x16}}UL && b == 0x{{magic2:x16}}UL) { write(1, "{{flag}}\n", {{flag.Length + 1}}); _exit(0); }
            _exit(2);
        }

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

    // Phase 4: canary, NX, and now PIE with ASLR, so every address is randomised each run and nothing
    // can be hardcoded. The leak primitive changes to a fixed-length over-read, write(1, buf, N), which
    // (unlike printf("%s")) dumps a known window of the live stack in one shot regardless of null bytes,
    // so it hands back BOTH the canary and a saved return address. From that return the exploit recovers
    // the image base, turns win() and the gadget offsets into runtime addresses, and only then fires the
    // ROP chain. Leak -> compute -> ROP against a fully hardened binary.
    private static string BuildAslrPieCode(string flag, ForgeRecipe recipe)
    {
        // Same invariant as the NX rung: an ASLR/PIE target is always built with its two win arguments, so I
        // guard once rather than suppress nullability with the null-forgiving operator.
        var magics = recipe.WinArgs ?? throw new InvalidOperationException("an ASLR/PIE target must carry its win arguments");
        var magic1 = magics[0];
        var magic2 = magics[1];
        return $$"""
        #include <unistd.h>
        #include <stdio.h>

        __asm__(
        ".text\n"
        ".globl gadget_pop_rdi\n"
        "gadget_pop_rdi: pop %rdi; ret\n"
        ".globl gadget_pop_rsi\n"
        "gadget_pop_rsi: pop %rsi; ret\n"
        );

        void {{recipe.WinSymbol}}(unsigned long a, unsigned long b) {
            if (a == 0x{{magic1:x16}}UL && b == 0x{{magic2:x16}}UL) { write(1, "{{flag}}\n", {{flag.Length + 1}}); _exit(0); }
            _exit(2);
        }

        void {{recipe.VulnSymbol}}(void) {
            char buf[{{recipe.BufferSize}}];
            read(0, buf, {{recipe.ReadSize}});
            write(1, buf, {{recipe.ReadSize}});
            read(0, buf, {{recipe.ReadSize}});
        }

        int main(void) { setvbuf(stdout, 0, _IONBF, 0); {{recipe.VulnSymbol}}(); return 0; }

        """;
    }
}
