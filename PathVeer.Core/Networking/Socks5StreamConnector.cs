using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PathVeer.Core.Networking;

/// <summary>
/// Establishes an RFC 1928 SOCKS5 CONNECT tunnel and returns the stream
/// over which the HTTP handler then speaks HTTP (and, for https targets,
/// TLS).
///
/// Scope (deliberately small): the no-authentication handshake (method
/// 0x00) only. If the proxy demands authentication, connection fails with
/// a clear error. Destination hostnames are forwarded to the proxy as
/// domain addresses (ATYP 0x03) so the proxy performs DNS resolution and
/// no local lookup or direct destination connection happens. IP-literal
/// destinations are forwarded as address types 0x01/0x04.
/// </summary>
internal static class Socks5StreamConnector
{
    private const byte Version = 0x05;
    private const byte CommandConnect = 0x01;
    private const byte MethodNoAuthenticationRequired = 0x00;
    private const byte MethodNoAcceptableMethods = 0xFF;
    private const byte AddressTypeIpv4 = 0x01;
    private const byte AddressTypeDomainName = 0x03;
    private const byte AddressTypeIpv6 = 0x04;

    public static async ValueTask<Stream> ConnectAsync(
        DnsEndPoint target,
        UpstreamProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(proxy);

        Socket socket = new(SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        try
        {
            await ConnectToProxyAsync(socket, proxy, cancellationToken);

            NetworkStream stream = new(socket, ownsSocket: true);

            try
            {
                await HandshakeAsync(stream, target, cancellationToken);
                return stream;
            }
            catch
            {
                await stream.DisposeAsync();
                throw;
            }
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task ConnectToProxyAsync(
        Socket socket,
        UpstreamProxyOptions proxy,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(proxy.Host, out IPAddress? proxyAddress))
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(
                proxy.Host,
                cancellationToken);

            proxyAddress =
                addresses.FirstOrDefault(
                    address =>
                        address.AddressFamily ==
                        AddressFamily.InterNetwork)
                ?? addresses.FirstOrDefault()
                ?? throw new InvalidOperationException(
                    $"Upstream proxy host '{proxy.Host}' could not be " +
                    "resolved.");
        }

        await socket.ConnectAsync(
            proxyAddress,
            proxy.Port,
            cancellationToken);
    }

    private static async Task HandshakeAsync(
        NetworkStream stream,
        DnsEndPoint target,
        CancellationToken cancellationToken)
    {
        // Greeting: offer the no-authentication method only.
        byte[] greeting = [Version, 0x01, MethodNoAuthenticationRequired];
        await stream.WriteAsync(
            greeting.AsMemory(0, greeting.Length),
            cancellationToken);

        byte[] choice = await ReadExactlyAsync(stream, 2, cancellationToken);

        if (choice[0] != Version)
        {
            throw new InvalidOperationException(
                "SOCKS5 proxy returned an invalid greeting response " +
                $"version 0x{choice[0]:X2}.");
        }

        if (choice[1] != MethodNoAuthenticationRequired)
        {
            throw new InvalidOperationException(
                choice[1] == MethodNoAcceptableMethods
                    ? "SOCKS5 proxy accepts none of the offered " +
                      "authentication methods."
                    : $"SOCKS5 proxy requires authentication method " +
                      $"0x{choice[1]:X2}, which is not supported.");
        }

        // CONNECT request.
        (byte addressType, byte[] addressBytes) =
            EncodeTargetAddress(target.Host);

        using MemoryStream request = new();
        request.WriteByte(Version);
        request.WriteByte(CommandConnect);
        request.WriteByte(0x00);
        request.WriteByte(addressType);

        if (addressType == AddressTypeDomainName)
        {
            if (addressBytes.Length > 255)
            {
                throw new InvalidOperationException(
                    "SOCKS5 destination hostname exceeds 255 bytes.");
            }

            request.WriteByte((byte)addressBytes.Length);
        }

        request.Write(addressBytes);

        int port = target.Port is > 0 and <= 65535
            ? target.Port
            : throw new InvalidOperationException(
                "SOCKS5 destination port is out of range.");
        request.WriteByte((byte)(port >> 8));
        request.WriteByte((byte)(port & 0xFF));

        await stream.WriteAsync(
            request.GetBuffer().AsMemory(0, (int)request.Length),
            cancellationToken);

        // Reply: VER, REP, RSV, ATYP, then the bound address/port.
        byte[] head = await ReadExactlyAsync(stream, 4, cancellationToken);

        if (head[0] != Version)
        {
            throw new InvalidOperationException(
                "SOCKS5 proxy returned an invalid reply version " +
                $"0x{head[0]:X2}.");
        }

        if (head[1] != 0x00)
        {
            throw new InvalidOperationException(
                $"SOCKS5 proxy refused the CONNECT request to " +
                $"{target.Host}:{target.Port}: {DescribeReply(head[1])}.");
        }

        // Drain the bound address AND bound port (the HTTP stream must
        // start cleanly after the reply): BND.PORT is always 2 bytes.
        int boundAddressLength = head[3] switch
        {
            AddressTypeIpv4 => 4 + 2,
            AddressTypeIpv6 => 16 + 2,
            AddressTypeDomainName =>
                1
                + (await ReadExactlyAsync(stream, 1, cancellationToken))[0]
                + 2,
            _ => throw new InvalidOperationException(
                $"SOCKS5 proxy replied with an unsupported address type " +
                $"0x{head[3]:X2}.")
        };

        if (boundAddressLength > 0)
        {
            await ReadExactlyAsync(
                stream,
                boundAddressLength,
                cancellationToken);
        }
    }

    private static (byte AddressType, byte[] AddressBytes)
        EncodeTargetAddress(string host)
    {
        if (IPAddress.TryParse(host, out IPAddress? address))
        {
            byte[] bytes = address.GetAddressBytes();

            return bytes.Length == 4
                ? (AddressTypeIpv4, bytes)
                : (AddressTypeIpv6, bytes);
        }

        return (AddressTypeDomainName, Encoding.ASCII.GetBytes(host));
    }

    private static async Task<byte[]> ReadExactlyAsync(
        Stream stream,
        int count,
        CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int read = 0;

        while (read < count)
        {
            int received = await stream.ReadAsync(
                buffer.AsMemory(read),
                cancellationToken);

            if (received <= 0)
            {
                throw new InvalidOperationException(
                    "SOCKS5 proxy closed the connection during the " +
                    "handshake.");
            }

            read += received;
        }

        return buffer;
    }

    private static string DescribeReply(byte reply) => reply switch
    {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => $"reply code 0x{reply:X2}"
    };
}
