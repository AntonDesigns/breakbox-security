// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// The process-spawn seam for the host, kept apart from IProcessRunner because hosting a pwn target is
// byte-oriented (the exploit and the leak are raw bytes, not text) and bounded by a wall clock (a target
// ROP'd into a loop has to be killed). Splitting it out lets NsjailHost's argv-building logic be tested
// with a fake, the same way GccCompiler's parsing is tested without a real gcc.
public interface ISandboxRunner
{
    SandboxOutcome Run(string file, IReadOnlyList<string> args, byte[] stdin, int wallClockMs);
}

// The raw result of a sandboxed run: the exit code, the bytes it wrote, and whether we killed it at the
// wall clock.
public sealed record SandboxOutcome(int ExitCode, byte[] StdOut, bool TimedOut);
