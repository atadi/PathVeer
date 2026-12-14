using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace PathVeer.Core.Domains.DnsWire;

/// <summary>
/// Local, upstream-independent resolver health probe (Phase 3E.3B.2).
///
/// The independent watchdog (deployment/domain-intelligence/
/// Invoke-PathVeerDnsRecovery.ps1) and the Service's activation gate both
/// send a distinctive TXT query to the loopback resolver and require a
/// deterministic, PathVeer-generated answer carrying
/// <see cref="HealthMarker"/>. No upstream DNS or Internet connectivity is
/// involved; the forwarder answers the probe locally before forwarding or
/// classification, so the probe can never establish family trust or
/// create routes. A third-party DNS interceptor (e.g. the sing-box
/// hijack-dns configuration observed in 3E.3B.1) cannot produce the
/// marker and therefore fails the probe.
///
/// Verification is strict but bounded: transaction ID, QR flag, answer
/// count, question correspondence and the exact marker must all match.
/// The caller uses a CONNECTED UDP socket so the source endpoint is also
/// pinned to the expected loopback resolver.
/// </summary>
public static class DnsResolverHealthProbe
{
    public const string ProbeQuestionName = "health.pathveer.local";
    public const string HealthMarker = "pathveer-resolver-health-v1";
    public const ushort ProbeQuestionType = 16; // TXT

    private static readonly byte[] QuestionWire = BuildQuestionWire();
    private static readonly byte[] MarkerBytes = Encoding.ASCII.GetBytes(HealthMarker);

    private static byte[] BuildQuestionWire()
    {
        using var stream = new MemoryStream();

        foreach (string label in ProbeQuestionName.Split('.'))
        {
            stream.WriteByte((byte)label.Length);
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            stream.Write(bytes, 0, bytes.Length);
        }

        stream.WriteByte(0); // root terminator
        Span<byte> suffix = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(suffix, ProbeQuestionType);
        BinaryPrimitives.WriteUInt16BigEndian(suffix[2..], 1); // IN
        stream.Write(suffix);

        return stream.ToArray();
    }

    /// <summary>Builds a minimal DNS query with the given transaction ID.</summary>
    public static byte[] BuildProbeQuery(ushort transactionId)
    {
        byte[] query = new byte[12 + QuestionWire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(query, transactionId);
        query[2] = 0x01; // RD
        query[3] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(4), 1); // QD
        QuestionWire.CopyTo(query, 12);

        return query;
    }

    /// <summary>True for the watchdog's distinctive TXT query.</summary>
    public static bool IsHealthProbe(ParsedDnsMessage query)
    {
        return !query.IsResponse
            && query.QuestionCount >= 1
            && string.Equals(
                query.QuestionName,
                ProbeQuestionName,
                StringComparison.OrdinalIgnoreCase)
            && query.QuestionType == ProbeQuestionType;
    }

    /// <summary>
    /// Builds the deterministic local health answer from the PROBE QUERY:
    /// same transaction ID, question echoed, one TXT answer containing
    /// <see cref="HealthMarker"/>. Never forwarded upstream.
    /// </summary>
    public static byte[] BuildHealthResponse(byte[] query)
    {
        if (query.Length < 12)
        {
            return [];
        }

        // Question section length from the query (name + type + class).
        int offset = 12;
        if (DnsMessageReader.TryReadName(query, ref offset) is null
            || offset + 4 > query.Length)
        {
            return [];
        }

        int questionLength = offset + 4 - 12;

        // Header (12) + question + answer header (12) + TXT length + marker.
        byte[] response = new byte[12 + questionLength + 12 + 1 + MarkerBytes.Length];
        int cursor = 0;

        // Header.
        response[cursor++] = query[0];
        response[cursor++] = query[1];
        response[cursor++] = 0x81; // QR + RD
        response[cursor++] = 0x80; // RA
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), 1); // QD
        cursor += 2;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), 1); // AN
        cursor += 2;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), 0); // NS
        cursor += 2;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), 0); // AR
        cursor += 2;

        // Question (verbatim from the query).
        Array.Copy(query, 12, response, cursor, questionLength);
        cursor += questionLength;

        // Answer: name pointer to the question, TXT/IN, TTL 0, RDATA = marker.
        response[cursor++] = 0xC0;
        response[cursor++] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), ProbeQuestionType);
        cursor += 2;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(cursor), 1); // IN
        cursor += 2;
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(cursor), 0); // TTL
        cursor += 4;
        BinaryPrimitives.WriteUInt16BigEndian(
            response.AsSpan(cursor), (ushort)(MarkerBytes.Length + 1));
        cursor += 2;
        response[cursor++] = (byte)MarkerBytes.Length;
        MarkerBytes.CopyTo(response, cursor);

        return response;
    }

    /// <summary>
    /// Verifies a health response: transaction ID, QR flag, QD/AN counts,
    /// question correspondence and the exact PathVeer marker. Rejects
    /// spoofed, intercepted and unrelated DNS responses.
    /// </summary>
    public static bool VerifyResponse(byte[] query, byte[] response)
    {
        if (query.Length < 12 || response.Length < 12 + QuestionWire.Length + 12)
        {
            return false;
        }

        if (response[0] != query[0] || response[1] != query[1])
        {
            return false; // Transaction ID mismatch.
        }

        if ((response[2] & 0x80) == 0)
        {
            return false; // Not a response.
        }

        if (BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(4)) != 1
            || BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(6)) != 1)
        {
            return false; // Exactly one question and one answer expected.
        }

        // Question correspondence (name wire + type + class).
        for (int i = 0; i < QuestionWire.Length; i++)
        {
            if (response[12 + i] != QuestionWire[i])
            {
                return false;
            }
        }

        // Answer must carry OUR marker (a length-prefixed TXT string).
        if (response.Length < 13 + MarkerBytes.Length)
        {
            return false;
        }

        ReadOnlySpan<byte> tail = response.AsSpan(response.Length - MarkerBytes.Length);
        return tail.SequenceEqual(MarkerBytes)
            && response[response.Length - MarkerBytes.Length - 1] == (byte)MarkerBytes.Length;
    }

    /// <summary>
    /// Sends one bounded probe to the given endpoint using a CONNECTED UDP
    /// socket (source endpoint pinning). Returns true only for a verified
    /// genuine PathVeer health answer.
    /// </summary>
    public static async Task<bool> ProbeAsync(
        IPEndPoint resolver,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ushort transactionId = (ushort)Random.Shared.Next(1, ushort.MaxValue);
        byte[] query = BuildProbeQuery(transactionId);

        try
        {
            using var udp = new UdpClient();
            udp.Connect(resolver);
            await udp.SendAsync(query, cancellationToken);

            UdpReceiveResult received = await udp
                .ReceiveAsync(cancellationToken)
                .AsTask()
                .WaitAsync(timeout, cancellationToken);

            // Connected socket guarantees the expected source endpoint.
            return received.RemoteEndPoint.Equals(resolver)
                && VerifyResponse(query, received.Buffer);
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }
}
