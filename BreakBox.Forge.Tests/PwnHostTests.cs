// BreakBox. Written by Max-Anton Horvat. Complex Software Systems (S6).
// Signature 0x4D414836 = "MAH6" in ASCII (my initials + semester 6). I wrote this.

using System.Net;
using System.Net.Sockets;
using System.Text;
using Xunit;
using BreakBox.Forge;

namespace BreakBox.Forge.Tests;

// What the network front OWNS, driven with a fake host so it runs on any host (Windows included) and never
// needs nsjail: one connection reads the exploit, runs the target with it, and writes back what the target
// printed, raw bytes and all; the read is bounded so a client cannot stream forever; and the TCP server
// serves a real loopback connection end to end. The real nsjail confinement is proven elsewhere; this pins
// the plumbing that carries bytes to and from it.
public class PwnHostTests
{
    [Fact]
    public async Task Connection_runs_the_target_with_the_exploit_and_writes_back_its_output()
    {
        var host = new FakeNativeHost(new HostResult(0, Encoding.ASCII.GetBytes("BR{pwned}\n"), false));
        using var input = new MemoryStream([0x41, 0x00, 0x42]);   // exploit bytes, a null in the middle
        using var output = new MemoryStream();

        await new PwnConnection(host, "/forge/target").ServeAsync(input, output);

        Assert.Equal("/forge/target", host.LastElfPath);
        Assert.Equal(new byte[] { 0x41, 0x00, 0x42 }, host.LastStdin);          // reached the host verbatim
        Assert.Equal("BR{pwned}\n", Encoding.ASCII.GetString(output.ToArray())); // and the flag came back
    }

    [Fact]
    public async Task Connection_caps_the_exploit_so_a_client_cannot_stream_unbounded_bytes()
    {
        var host = new FakeNativeHost(new HostResult(0, [], false));
        var oversize = new byte[100];
        Array.Fill(oversize, (byte)'A');
        using var input = new MemoryStream(oversize);
        using var output = new MemoryStream();

        await new PwnConnection(host, "/forge/target", maxInputBytes: 16).ServeAsync(input, output);

        Assert.Equal(16, host.LastStdin!.Length);   // only the capped amount was handed to the host
    }

    [Fact]
    public async Task Server_serves_one_loopback_connection_the_targets_output()
    {
        var host = new FakeNativeHost(new HostResult(0, Encoding.ASCII.GetBytes("BR{served}\n"), false));
        var server = new PwnServer(host, "/forge/target");
        using var cts = new CancellationTokenSource();
        var listening = new TaskCompletionSource<int>();

        var run = server.RunAsync(new IPEndPoint(IPAddress.Loopback, 0), cts.Token, port => listening.SetResult(port));
        var port = await listening.Task;

        byte[] back;
        var exploit = new byte[] { 0x41, 0x00, 0x42 };
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, port);
            using var stream = client.GetStream();
            await stream.WriteAsync(exploit);
            client.Client.Shutdown(SocketShutdown.Send);   // half-close so the host sees EOF and runs once
            back = Pwn.ReadAll(stream, 2000);
        }

        Assert.Equal("BR{served}\n", Encoding.ASCII.GetString(back));
        Assert.Equal(exploit, host.LastStdin);

        cts.Cancel();
        await run;   // the server stops cleanly when cancelled
    }
}
