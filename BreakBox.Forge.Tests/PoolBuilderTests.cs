// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Linq;
using System.Text;
using System.Text.Json;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// The publish step proven for real on Linux: the pool it writes is exactly what the API consumes - a
// study-copy ELF per seed (safe to hand out) plus that seed's real-flag HASH (so the API's existing judge
// can verify a capture without the forge or the real flag ever reaching the API). The real flag must be
// in the hash but never in the bytes.
public class PoolBuilderTests
{
    [SkippableFact]
    public void Build_writes_a_study_elf_and_the_real_flag_hash_for_each_seed()
    {
        Skip.IfNot(
            OperatingSystem.IsLinux() && NativeTools.Available("gcc", "nm", "objdump"),
            "needs the gcc toolchain (the Linux CI leg / WSL)");

        using var pool = new TempDir();
        string[] seeds = ["pool-a", "pool-b"];

        var manifest = PoolBuilder.Build(pool.Root, seeds, Mitigation.None, new GccCompiler());

        Assert.Equal(PoolBuilder.OverflowLevel, manifest.Level);
        Assert.Equal(2, manifest.Entries.Count);

        foreach (var seed in seeds)
        {
            var entry = manifest.Entries.Single(e => e.Seed == seed);
            Assert.Equal("None", entry.Rung);

            // the ELF named in the manifest exists in the pool
            var elfPath = Path.Combine(pool.Root, entry.File);
            Assert.True(File.Exists(elfPath), $"{entry.File} should be in the pool");

            // the recorded hash is the hash of this seed's REAL flag (what the API judge expects)...
            var realFlag = VulnerableTargetGenerator.Generate(seed, Mitigation.None).Flag;
            Assert.Equal(PoolBuilder.FlagHash(realFlag), entry.FlagHash);

            // ...but the real flag itself is nowhere in the shipped bytes (it is the study copy)
            var bytes = Encoding.ASCII.GetString(File.ReadAllBytes(elfPath));
            Assert.DoesNotContain(realFlag, bytes, StringComparison.Ordinal);
        }

        // the manifest is written to the pool as JSON the API can read back
        var onDisk = JsonSerializer.Deserialize<PoolManifest>(
            File.ReadAllText(Path.Combine(pool.Root, "manifest.json")),
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        Assert.NotNull(onDisk);
        Assert.Equal(2, onDisk!.Entries.Count);
    }
}
