// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using BreakBox.Forge;

// Builds the Level 5 study-copy pool the API serves. Usage:
//   dotnet run --project BreakBox.Forge.Cli -- <outputDir> [count] [rung]
// Defaults: 8 targets at the None (ret2win) rung, the first playable Phase. The seeds are stable
// (overflow-0001 ...), so the same run reproduces the same pool. Each target is a study copy (placeholder
// flag), and the manifest records the real-flag hash the API verifies against. gcc must be on PATH.

var outputDir = args.Length > 0 ? args[0] : "pool";
var count = args.Length > 1 && int.TryParse(args[1], out var n) ? n : 8;
var rung = args.Length > 2 && Enum.TryParse<Mitigation>(args[2], ignoreCase: true, out var m) ? m : Mitigation.None;

var seeds = Enumerable.Range(1, count).Select(i => $"overflow-{i:0000}").ToList();

Console.WriteLine($"Building {count} Level 5 study targets at rung {rung} into '{outputDir}' ...");
var manifest = PoolBuilder.Build(outputDir, seeds, rung, new GccCompiler());

foreach (var e in manifest.Entries)
    Console.WriteLine($"  {e.Seed}  {e.Rung,-8}  {e.File}  flagHash={e.FlagHash[..12]}...");

Console.WriteLine($"Done: {manifest.Entries.Count} targets + manifest.json in '{outputDir}'.");
return 0;
