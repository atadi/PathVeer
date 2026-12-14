using System.Buffers.Binary;
using System.Net;

namespace DomainRoutingPoc.DnsWire;

/// <summary>
/// Builds minimal scripted DNS RESPONSE bytes for the controlled upstream
/// fixture (header + echoed question + answer records). The prototype
/// parser (MinimalDnsParser) reads these back.
/// </summary>
public static class MinimalDnsResponseBuilder
{
    public sealed class AnswerRecord(string name, ushort type, uint ttl, byte[] rdata)
    {
        public string Name { get; } = name;
        public ushort Type { get; } = type;
        public uint Ttl { get; } = ttl;
        public byte[] Rdata { get; } = rdata;
    }

    public static byte[] BuildResponse(
        ushort id,
        string questionName,
        ushort questionType,
        IReadOnlyList<AnswerRecord> answers,
        bool truncated = false)
    {
        using MemoryStream m = new();

        // Header: ID, flags (QR=1, RD=1, RA=1, TC optional), counts.
        WriteU16(m, id);
        ushort flags = (ushort)(0x8180 | (truncated ? 0x0200 : 0));
        WriteU16(m, flags);
        WriteU16(m, 1); // QDCOUNT
        WriteU16(m, (ushort)answers.Count); // ANCOUNT
        WriteU16(m, 0);
        WriteU16(m, 0);

        // Question (echoed; no compression needed for the fixture).
        WriteName(m, questionName);
        WriteU16(m, questionType);
        WriteU16(m, 1); // IN

        foreach (AnswerRecord answer in answers)
        {
            // Use a compression pointer to the question name when the
            // answer name equals the question name (exercises the parser's
            // pointer handling); otherwise write the full name.
            if (string.Equals(
                    answer.Name,
                    questionName,
                    StringComparison.OrdinalIgnoreCase))
            {
                m.WriteByte(0xC0);
                m.WriteByte(0x0C);
            }
            else
            {
                WriteName(m, answer.Name);
            }

            WriteU16(m, answer.Type);
            WriteU16(m, 1); // IN
            WriteU32(m, answer.Ttl);
            WriteU16(m, (ushort)answer.Rdata.Length);
            m.Write(answer.Rdata);
        }

        return m.ToArray();
    }

    public static byte[] Ipv4Rdata(IPAddress address) => address.GetAddressBytes();

    public static byte[] CnameRdata(string target)
    {
        using MemoryStream m = new();
        WriteName(m, target);
        return m.ToArray();
    }

    private static void WriteName(MemoryStream m, string name)
    {
        foreach (string label in name.Split('.'))
        {
            if (label.Length == 0)
            {
                continue;
            }

            m.WriteByte((byte)label.Length);
            foreach (char c in label)
            {
                m.WriteByte((byte)c);
            }
        }
        m.WriteByte(0);
    }

    private static void WriteU16(MemoryStream m, ushort value)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, value);
        m.Write(b);
    }

    private static void WriteU32(MemoryStream m, uint value)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, value);
        m.Write(b);
    }
}
