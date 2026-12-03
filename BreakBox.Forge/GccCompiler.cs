// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Diagnostics;
using System.Globalization;

namespace BreakBox.Forge;

// Drives real gcc to turn generated C into a Linux ELF, then reads the win() address out of the binary
// with nm. This is the only part of the forge that needs a toolchain, which is exactly why it sits
// behind INativeCompiler: on CI and on a Linux dev box gcc is on PATH, and nothing above here has to
// know it exists.
public sealed class GccCompiler : INativeCompiler
{
    public CompiledTarget Compile(VulnerableTarget target, string outputDir)
    {
        Directory.CreateDirectory(outputDir);
        var sourcePath = Path.Combine(outputDir, "target.c");
        var elfPath = Path.Combine(outputDir, "target");
        File.WriteAllText(sourcePath, target.Code);

        var args = new List<string>(target.Recipe.CompileFlags) { "-o", elfPath, sourcePath };
        var gcc = Run("gcc", args);
        if (gcc.ExitCode != 0)
            throw new InvalidOperationException($"gcc failed ({gcc.ExitCode}): {gcc.StdErr}");

        return new CompiledTarget(elfPath, ReadSymbolAddress(elfPath, target.Recipe.WinSymbol));
    }

    // nm prints "<hex addr> T win" for a defined function symbol; pull the address for the one we want.
    private static ulong ReadSymbolAddress(string elfPath, string symbol)
    {
        var nm = Run("nm", [elfPath]);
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

    private static (int ExitCode, string StdOut, string StdErr) Run(string file, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var a in args)
            psi.ArgumentList.Add(a);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {file}");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit(30_000);
        return (process.ExitCode, stdout, stderr);
    }
}
