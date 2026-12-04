// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace BreakBox.Forge;

// Drives gcc to turn generated C into a Linux ELF, then reads back out of the real binary everything the
// exploit needs: win()'s address and any planted gadgets (nm), and vuln()'s stack layout (objdump).
// Reading the layout from the artifact instead of guessing it keeps the forge honest across compiler
// versions, because the canary, the frame padding and the gadget addresses a given gcc chooses are facts
// of the binary, not of the source. This is the only part of the forge that needs a toolchain, which is
// why it sits behind INativeCompiler; the process spawn sits behind IProcessRunner, so the parsing logic
// here is testable on any host with a fake runner.
public sealed partial class GccCompiler : INativeCompiler
{
    private readonly IProcessRunner _runner;

    // The default is the real toolchain; tests pass a fake runner to drive the logic without gcc.
    public GccCompiler() : this(new SystemProcessRunner())
    {
    }

    public GccCompiler(IProcessRunner runner) => _runner = runner;

    public CompiledTarget Compile(VulnerableTarget target, string outputDir)
    {
        Directory.CreateDirectory(outputDir);
        var sourcePath = Path.Combine(outputDir, "target.c");
        var elfPath = Path.Combine(outputDir, "target");
        File.WriteAllText(sourcePath, target.Code);

        var args = new List<string>(target.Recipe.CompileFlags) { "-o", elfPath, sourcePath };
        var gcc = _runner.Run("gcc", args);
        if (gcc.ExitCode != 0)
            throw new InvalidOperationException($"gcc failed ({gcc.ExitCode}): {gcc.StdErr}");

        var symbols = ReadSymbols(elfPath);
        var winAddress = Resolve(symbols, target.Recipe.WinSymbol, elfPath);

        var dump = Disassemble(elfPath);

        // The frame is laid out buf .. [canary] .. saved rbp .. return address. gcc puts the single
        // buffer at the bottom of the frame (rbp - framesize) and, with a canary, stores it at rbp-8.
        // So from the one frame size the whole layout follows: return at framesize+8, canary at
        // framesize-8. The canary only exists once -fstack-protector is armed (Phase 2 and up).
        var frameSize = ReadFrameSize(dump, target.Recipe.VulnSymbol, elfPath);
        var returnOffset = frameSize + 8;
        int? canaryOffset = target.Recipe.Mitigation >= Mitigation.Canary ? frameSize - 8 : null;

        // From Phase 3, resolve the planted ROP gadgets in the order the recipe named them. On a PIE
        // binary (Phase 4) these are image offsets, and win() is too, so the exploit also needs the image
        // offset of vuln()'s saved return address: it leaks that return at runtime, subtracts this offset
        // to recover the randomised base, and only then knows where win() and the gadgets really are.
        var gadgets = (target.Recipe.GadgetSymbols ?? [])
            .Select(symbol => Resolve(symbols, symbol, elfPath))
            .ToList();
        int? mainReturnOffset = target.Recipe.Mitigation >= Mitigation.AslrPie
            ? ReadMainReturnOffset(dump, target.Recipe.VulnSymbol, elfPath)
            : null;

        return new CompiledTarget(elfPath, winAddress, returnOffset, canaryOffset, gadgets, mainReturnOffset);
    }

    // nm prints "<hex addr> T <name>" for each defined symbol; read them all once into a map.
    private Dictionary<string, ulong> ReadSymbols(string elfPath)
    {
        var nm = _runner.Run("nm", [elfPath]);
        if (nm.ExitCode != 0)
            throw new InvalidOperationException($"nm failed ({nm.ExitCode}): {nm.StdErr}");

        var map = new Dictionary<string, ulong>(StringComparer.Ordinal);
        foreach (var line in nm.StdOut.Split('\n'))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 3)
                map[parts[2]] = ulong.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        return map;
    }

    private static ulong Resolve(Dictionary<string, ulong> symbols, string symbol, string elfPath) =>
        symbols.TryGetValue(symbol, out var address)
            ? address
            : throw new InvalidOperationException($"symbol '{symbol}' not found in {elfPath}");

    private string Disassemble(string elfPath)
    {
        var dump = _runner.Run("objdump", ["-d", "--no-show-raw-insn", elfPath]);
        if (dump.ExitCode != 0)
            throw new InvalidOperationException($"objdump failed ({dump.ExitCode}): {dump.StdErr}");
        return dump.StdOut;
    }

    // Inside the vuln() block the prologue reserves the frame with a single "sub $0xNN,%rsp". That
    // immediate is the frame size, the distance from the buffer (at the bottom of the frame) to the
    // saved frame pointer.
    private static int ReadFrameSize(string dump, string vulnSymbol, string elfPath)
    {
        foreach (var line in FunctionBody(dump, vulnSymbol))
        {
            var match = FrameSubPattern().Match(line);
            if (match.Success)
                return int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        throw new InvalidOperationException($"no frame prologue found for '{vulnSymbol}' in {elfPath}");
    }

    // The saved return address in vuln()'s frame points to the instruction right after "call vuln" in
    // main(); its image offset is what the PIE exploit subtracts from the leaked return to get the base.
    private static int ReadMainReturnOffset(string dump, string vulnSymbol, string elfPath)
    {
        var sawCall = false;
        foreach (var line in FunctionBody(dump, "main"))
        {
            var match = InstrLinePattern().Match(line);
            if (!match.Success)
                continue;

            if (sawCall)
                return int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

            var insn = match.Groups[2].Value;
            if (insn.StartsWith("call", StringComparison.Ordinal) && insn.Contains($"<{vulnSymbol}>", StringComparison.Ordinal))
                sawCall = true;
        }

        throw new InvalidOperationException($"no 'call {vulnSymbol}' return site found in main in {elfPath}");
    }

    // The disassembly lines of one function: everything after its "<name>:" label, up to the next label.
    private static IEnumerable<string> FunctionBody(string dump, string symbol)
    {
        var inside = false;
        foreach (var raw in dump.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.EndsWith($"<{symbol}>:", StringComparison.Ordinal))
            {
                inside = true;
                continue;
            }

            if (!inside)
                continue;

            if (line.Length > 0 && line.EndsWith(">:", StringComparison.Ordinal))
                yield break;

            yield return line;
        }
    }

    [GeneratedRegex(@"sub\s+\$0x([0-9a-f]+),%rsp")]
    private static partial Regex FrameSubPattern();

    [GeneratedRegex(@"^\s*([0-9a-f]+):\s+(.*)$")]
    private static partial Regex InstrLinePattern();
}
