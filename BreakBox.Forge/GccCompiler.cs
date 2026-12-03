// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Globalization;

namespace BreakBox.Forge;

// Drives gcc to turn generated C into a Linux ELF, then reads the win() address out of the binary with
// nm. This is the only part of the forge that needs a toolchain, which is why it sits behind
// INativeCompiler; the actual process spawn sits behind IProcessRunner, so the "which flags, how to
// read nm" logic here is testable on any host with a fake runner.
public sealed class GccCompiler : INativeCompiler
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

        return new CompiledTarget(elfPath, ReadSymbolAddress(elfPath, target.Recipe.WinSymbol));
    }

    // nm prints "<hex addr> T win" for a defined function symbol; pull the address for the one we want.
    private ulong ReadSymbolAddress(string elfPath, string symbol)
    {
        var nm = _runner.Run("nm", [elfPath]);
        if (nm.ExitCode != 0)
            throw new InvalidOperationException($"nm failed ({nm.ExitCode}): {nm.StdErr}");

        foreach (var line in nm.StdOut.Split('\n'))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 3 && parts[2] == symbol)
                return ulong.Parse(parts[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }

        throw new InvalidOperationException($"symbol '{symbol}' not found in {elfPath}");
    }
}
