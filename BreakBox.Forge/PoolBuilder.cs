// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BreakBox.Forge;

// One published target in the pool: the seed, the rung it was built at, the study-copy ELF's file name,
// and the SHA-256 (hex, lower) of that seed's REAL flag. The real flag itself is never written anywhere -
// only its hash, which is what the API verifies a submission against. The study ELF carries only the
// placeholder, so the whole pool is safe to ship.
public sealed record PoolEntry(string Seed, string Rung, string File, string FlagHash);

// The manifest the forge writes and the API reads: which level this pool is for, and its entries.
public sealed record PoolManifest(int Level, IReadOnlyList<PoolEntry> Entries);

// Builds the publishable pool of Level 5 targets: for each seed it compiles the STUDY copy (placeholder
// flag) to an ELF the API can hand out, and records that seed's real-flag hash so the API's existing
// flag-hash judge can verify a capture. The toolchain (gcc) runs HERE, in the forge/CI, never on the
// deployed API - the API only ever serves the finished bytes and checks a hash. Not implemented yet.
public static class PoolBuilder
{
    public const int OverflowLevel = 5;

    public static PoolManifest Build(
        string outputDir, IReadOnlyList<string> seeds, Mitigation rung, INativeCompiler compiler)
    {
        Directory.CreateDirectory(outputDir);
        var entries = new List<PoolEntry>();

        foreach (var seed in seeds)
        {
            // The real target is generated only to read its flag (never compiled or shipped); the player
            // gets the STUDY copy, which has the same layout but a placeholder flag.
            var realFlag = VulnerableTargetGenerator.Generate(seed, rung).Flag;
            var study = VulnerableTargetGenerator.GenerateStudyCopy(seed, rung);

            var workDir = Path.Combine(Path.GetTempPath(), "bbpool-" + Guid.NewGuid().ToString("N"));
            try
            {
                var compiled = compiler.Compile(study, workDir);
                var fileName = $"overflow-{rung}-{seed}.elf";
                File.Copy(compiled.ElfPath, Path.Combine(outputDir, fileName), overwrite: true);
                entries.Add(new PoolEntry(seed, rung.ToString(), fileName, FlagHash(realFlag)));
            }
            finally
            {
                try { Directory.Delete(workDir, recursive: true); } catch { /* best effort cleanup */ }
            }
        }

        var manifest = new PoolManifest(OverflowLevel, entries);
        File.WriteAllText(
            Path.Combine(outputDir, "manifest.json"),
            JsonSerializer.Serialize(manifest, ManifestJson));
        return manifest;
    }

    // Web defaults (camelCase, case-insensitive) so the manifest the forge writes and the POCO the API
    // reads line up regardless of casing.
    private static readonly JsonSerializerOptions ManifestJson =
        new(JsonSerializerDefaults.Web) { WriteIndented = true };

    // The flag hash exactly as the API computes it (SHA-256 of the flag string, hex, lower), so the pool's
    // recorded hash and a player's submission are checked the same way in both repos.
    public static string FlagHash(string flag) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(flag)));
}
