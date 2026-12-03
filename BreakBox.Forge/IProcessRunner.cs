// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// A seam over "run a program, collect its result". The compiler wrapper's real logic is which flags it
// hands gcc and how it reads an address out of nm; none of that needs a Linux toolchain to be tested.
// Putting the one process spawn behind this interface lets that logic run on any host with a fake,
// while the single real implementation stays small and in one place.
public interface IProcessRunner
{
    ProcessOutcome Run(string file, IReadOnlyList<string> args);
}

// What a finished process left behind: its exit code and the two streams, already read to the end.
public sealed record ProcessOutcome(int ExitCode, string StdOut, string StdErr);
