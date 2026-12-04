using System.Buffers.Binary;
using System.Net;

namespace PathVeer.Core.Domains.DnsWire;

/// <summary>
/// Hardened DNS wire-format reader for the domain-intelligence pipeline.
/// Extracts A/AAAA answer records (with TTLs) from a forwarded upstream
/// response. Failures return null — the pipeline is fail-open: an
/// unparseable upstream response is still released to the client
/// unchanged, with no route decisions.
///
/// NOT a general DNS protocol stack: responses are forwarded raw, so
/// semantics (CNAME chains, EDNS OPT records, DNSSEC proofs) are
/// preserved by construction.
/// </summary>
public sealed record DnsAnswerRecord(
    string Name,
    ushort Type,
    uint Ttl,
    byte[] Rdata);

public sealed record ParsedDnsMessage(
    ushort Id,
    bool IsResponse,
    int QuestionCount,
    int AnswerCount,
    bool RecursionAvailable,
    byte Rcode,
    IReadOnlyList<DnsAnswerRecord> Answers,
    string? QuestionName = null,
    ushort QuestionType = 0,
    ushort QuestionClass = 0);

public static class DnsMessageReader
{
    public const ushort TypeA = 1;
    public const ushort TypeCNAME = 5;
    public const ushort TypeAAAA = 28;

    public static ParsedDnsMessage? TryParse(byte[] message)
    {
        if (message is null || message.Length < 12)
        {
            return null;
        }

        try
        {
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(message);
            bool isResponse = (message[2] & 0x80) != 0;
            int qd = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(4));
            int an = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(6));
            byte rcode = (byte)(message[3] & 0x0F);
            bool ra = (message[3] & 0x80) != 0;

            int offset = 12;

            string? questionName = null;
            ushort questionType = 0;
            ushort questionClass = 0;

            for (int i = 0; i < qd && offset < message.Length; i++)
            {
                string? name = TryReadName(message, ref offset);

                if (name is null || offset + 4 > message.Length)
                {
                    return null;
                }

                if (i == 0)
                {
                    questionName = name;
                    questionType = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset));
                    questionClass = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(offset + 2));
                }

                offset += 4; // type + class
            }

            List<DnsAnswerRecord> answers = [];

            for (int i = 0; i < an && offset < message.Length; i++)
            {
                string? name = TryReadName(message, ref offset);

                if (name is null || offset + 10 > message.Length)
                {
                    return null;
                }

                ushort type = BinaryPrimitives.ReadUInt16BigEndian(
                    message.AsSpan(offset));
                offset += 4; // type + class

                uint ttl = BinaryPrimitives.ReadUInt32BigEndian(
                    message.AsSpan(offset));
                offset += 4;

                int rdlength = BinaryPrimitives.ReadUInt16BigEndian(
                    message.AsSpan(offset));
                offset += 2;

                if (offset + rdlength > message.Length)
                {
                    return null;
                }

                byte[] rdata = message[offset..(offset + rdlength)];
                offset += rdlength;

                answers.Add(new DnsAnswerRecord(name, type, ttl, rdata));
            }

            return new ParsedDnsMessage(
                id,
                isResponse,
                qd,
                an,
                ra,
                rcode,
                answers,
                questionName,
                questionType,
                questionClass);
        }
        catch (IndexOutOfRangeException)
        {
            return null;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    public static IReadOnlyList<(string Name, IPAddress Address, uint Ttl)>
        ExtractIpv4(ParsedDnsMessage message)
    {
        List<(string, IPAddress, uint)> result = [];

        foreach (DnsAnswerRecord answer in message.Answers)
        {
            if (answer.Type == TypeA && answer.Rdata.Length == 4)
            {
                result.Add((
                    answer.Name,
                    new IPAddress(answer.Rdata),
                    answer.Ttl));
            }
        }

        return result;
    }

    public static IReadOnlyList<(string Name, string Target, uint Ttl)>
        ExtractCnames(ParsedDnsMessage message)
    {
        List<(string, string, uint)> result = [];

        foreach (DnsAnswerRecord answer in message.Answers)
        {
            if (answer.Type == TypeCNAME)
            {
                int offset = 0;
                string? target = TryReadName(answer.Rdata, ref offset);

                if (target is not null)
                {
                    result.Add((answer.Name, target, answer.Ttl));
                }
            }
        }

        return result;
    }

    /// <summary>Reads a (possibly compressed) name; returns null on any
    /// structural anomaly (bounds violation, pointer loop).</summary>
    public static string? TryReadName(byte[] message, ref int offset)
    {        List<string> labels = [];
        int jumps = 0;
        int cursor = offset;
        bool jumped = false;
        int consumedLength = offset;
        int totalLabels = 0;

        while (true)
        {
            if (cursor >= message.Length)
            {
                return null;
            }

            int length = message[cursor];

            if (length == 0)
            {
                cursor++;
                if (!jumped)
                {
                    consumedLength = cursor;
                }
                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (cursor + 1 >= message.Length)
                {
                    return null;
                }

                int pointer = ((length & 0x3F) << 8) | message[cursor + 1];

                if (!jumped)
                {
                    consumedLength = cursor + 2;
                }

                if (pointer >= cursor)
                {
                    return null; // Forward pointers only: prevents loops.
                }

                cursor = pointer;
                jumped = true;

                if (++jumps > 16)
                {
                    return null;
                }
                continue;
            }

            if (length > 63)
            {
                return null;
            }

            cursor++;
            totalLabels++;

            if (totalLabels > 32)
            {
                return null;
            }

            if (cursor + length > message.Length)
            {
                return null;
            }

            char[] chars = new char[length];

            for (int i = 0; i < length; i++)
            {
                chars[i] = (char)message[cursor + i];
            }

            labels.Add(new string(chars));
            cursor += length;
        }

        offset = consumedLength;
        return labels.Count == 0 ? "." : string.Join('.', labels);
    }

    private static bool SkipName(byte[] message, ref int offset)
    {
        return TryReadName(message, ref offset) is not null;
    }

    /// <summary>
    /// Builds a SERVFAIL response for a query: preserves the transaction
    /// ID and echoed question, sets QR=1, RCODE=2 (SERVFAIL), zero
    /// answer records. Used when a required direct route could not be
    /// confirmed or the upstream resolver failed.
    /// </summary>
    public static byte[] BuildServfail(byte[] query)
    {
        if (query is null || query.Length < 12)
        {
            return
            [
                0, 0,                // ID 0
                0x81, 0x82,          // QR=1, opcode 0, RD=1, RCODE=2
                0, 0,                // QD 0
                0, 0,                // AN 0
                0, 0,                // NS 0
                0, 0                 // AR 0
            ];
        }

        byte[] response = (byte[])query.Clone();
        response[2] = (byte)((response[2] | 0x80) & 0x9F); // QR=1, clear AA + TC
        response[3] = (byte)((response[3] & 0xF0) | 0x02); // RCODE=2 SERVFAIL
        response[6] = 0;         // ANCOUNT 0
        response[7] = 0;
        response[8] = 0;         // NSCOUNT 0
        response[9] = 0;
        response[10] = 0;        // ARCOUNT 0
        response[11] = 0;
        return response;
    }
}


