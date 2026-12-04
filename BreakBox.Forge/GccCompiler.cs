// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace BreakBox.Forge;

// Drives gcc to turn generated C into a Linux ELF, then reads back out of the real binary everything the
// exploit needs: win()'s address (nm) and the stack layout of vuln() (objdump). Reading the layout from
// the artifact instead of guessing it keeps the forge honest across compiler versions, because the
// canary and frame padding a given gcc chooses are facts of the binary, not of the source. This is the
// only part of the forge that needs a toolchain, which is why it sits behind INativeCompiler; the actual
// process spawn sits behind IProcessRunner, so this logic is testable on any host with a fake runner.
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

        // The frame is laid out buf .. [canary] .. saved rbp .. return address. gcc puts the single
        // buffer at the bottom of the frame (rbp - framesize) and, with a canary, stores it at rbp-8.
        // So from the one frame size the whole layout follows: return at framesize+8, canary at
        // framesize-8. The canary only exists once -fstack-protector is armed (Phase 2 and up).
        var frameSize = ReadFrameSize(elfPath, target.Recipe.VulnSymbol);
        var returnOffset = frameSize + 8;
        int? canaryOffset = target.Recipe.Mitigation >= Mitigation.Canary ? frameSize - 8 : null;

        // From Phase 3, resolve the planted ROP gadgets in the order the recipe named them.
        var gadgets = (target.Recipe.GadgetSymbols ?? [])
            .Select(symbol => Resolve(symbols, symbol, elfPath))
            .ToList();

        return new CompiledTarget(elfPath, winAddress, returnOffset, canaryOffset, gadgets);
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

    // objdump disassembles the binary; inside the vuln() block the prologue reserves the frame with a
    // single "sub $0xNN,%rsp". That immediate is the frame size, which is exactly the distance from the
    // buffer (at the bottom of the frame) to the saved frame pointer.
    private int ReadFrameSize(string elfPath, string vulnSymbol)
    {
        var dump = _runner.Run("objdump", ["-d", "--no-show-raw-insn", elfPath]);
        if (dump.ExitCode != 0)
            throw new InvalidOperationException($"objdump failed ({dump.ExitCode}): {dump.StdErr}");

        var lines = dump.StdOut.Split('\n');
        var inVuln = false;
        foreach (var line in lines)
        {
            if (line.EndsWith($"<{vulnSymbol}>:", StringComparison.Ordinal))
            {
                inVuln = true;
                continue;
            }

            if (!inVuln)
                continue;

            // left the function without finding the frame: the next label starts a new block.
            if (line.Length > 0 && line.EndsWith(">:", StringComparison.Ordinal))
                break;

            var match = FrameSubPattern().Match(line);
            if (match.Success)
                return int.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        throw new InvalidOperationException($"no frame prologue found for '{vulnSymbol}' in {elfPath}");
    }

    [GeneratedRegex(@"sub\s+\$0x([0-9a-f]+),%rsp")]
    private static partial Regex FrameSubPattern();
}
