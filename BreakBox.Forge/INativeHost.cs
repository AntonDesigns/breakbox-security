// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

namespace BreakBox.Forge;

// Hosts one forged target behind a locked-down sandbox: hands it the player's bytes on stdin and gives
// back whatever it printed. This is how a Level 5 target is reached remotely. The exploit is only ever
// INPUT to this call, never code I run, so the player pwns the real binary while the copy they downloaded
// for study carries only a placeholder flag. The sandbox itself (namespaces, seccomp, rlimits, a wall
// clock) lives behind the implementation; callers see only bytes in, bytes out.
public interface INativeHost
{
    HostResult Run(string elfPath, byte[] stdin);
}

// What the hosted target did: its exit code, whatever it wrote (raw bytes, because a leak exploit prints
// stack data that includes null bytes), and whether the sandbox had to kill it for outrunning the clock.
public sealed record HostResult(int ExitCode, byte[] StdOut, bool TimedOut);
