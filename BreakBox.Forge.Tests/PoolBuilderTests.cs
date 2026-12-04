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
    // One shared options instance, reused across every (de)serialization in these tests, rather than
    // allocating a fresh JsonSerializerOptions per call (CA1869). Web defaults match what PoolBuilder writes.
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);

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
            File.ReadAllText(Path.Combine(pool.Root, "manifest.json")), WebJson);
        Assert.NotNull(onDisk);
        Assert.Equal(2, onDisk!.Entries.Count);
    }

    // The build ORCHESTRATION, proven on any host (Windows CI included) by standing in a fake compiler for
    // gcc. This pins everything around the toolchain: a study ELF copied into the pool per seed, the real
    // flag's hash recorded (never the flag), and a manifest the API can read back. The Linux leg above proves
    // the same thing end to end with a real compile; this one keeps the orchestration covered where gcc is absent.
    [Fact]
    public void Build_copies_the_compiled_study_elf_and_records_each_real_flag_hash()
    {
        using var work = new TempDir();
        // a stand-in for the compiled ELF on disk, so Build has real bytes to copy into the pool
        var compiledElf = Path.Combine(work.Root, "compiled.elf");
        File.WriteAllBytes(compiledElf, [0x7f, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1, 0]);
        var compiler = new StubCompiler(new CompiledTarget(compiledElf, 0x401000UL, 72, CanaryOffset: null));

        using var pool = new TempDir();
        string[] seeds = ["pool-a", "pool-b"];

        var manifest = PoolBuilder.Build(pool.Root, seeds, Mitigation.None, compiler);

        Assert.Equal(PoolBuilder.OverflowLevel, manifest.Level);
        Assert.Equal(2, manifest.Entries.Count);

        foreach (var seed in seeds)
        {
            var entry = manifest.Entries.Single(e => e.Seed == seed);
            Assert.Equal("None", entry.Rung);

            // the ELF named in the manifest was copied into the pool
            Assert.True(File.Exists(Path.Combine(pool.Root, entry.File)), $"{entry.File} should be in the pool");

            // the recorded hash is this seed's REAL flag hash, exactly what the API judge will check against
            var realFlag = VulnerableTargetGenerator.Generate(seed, Mitigation.None).Flag;
            Assert.Equal(PoolBuilder.FlagHash(realFlag), entry.FlagHash);
        }

        // the manifest round-trips as JSON the API can read back
        var onDisk = JsonSerializer.Deserialize<PoolManifest>(
            File.ReadAllText(Path.Combine(pool.Root, "manifest.json")), WebJson);
        Assert.NotNull(onDisk);
        Assert.Equal(2, onDisk!.Entries.Count);
    }
}
