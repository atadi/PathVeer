namespace DomainRoutingPoc.DnsWire;

/// <summary>
/// Minimal DNS wire-format reader for a forwarding resolver prototype.
/// Parses header + question and extracts A/AAAA/CNAME answer records,
/// including DNS name compression pointers. NOT a production protocol
/// stack: responses are forwarded as raw bytes upstream so the prototype
/// never has to re-serialize full messages.
/// </summary>
public sealed record DnsAnswer(string Name, ushort Type, uint Ttl, byte[] Rdata);

public sealed record ParsedDnsResponse(
    ushort Id,
    bool IsResponse,
    int QuestionCount,
    int AnswerCount,
    IReadOnlyList<DnsAnswer> Answers,
    IReadOnlyList<string> AnswerNames);

public static class MinimalDnsParser
{
    public const ushort TypeA = 1;
    public const ushort TypeAAAA = 28;
    public const ushort TypeCNAME = 5;

    public static ParsedDnsResponse ParseResponse(byte[] message)
    {
        if (message.Length < 12)
        {
            throw new ArgumentException("DNS message shorter than the 12-byte header.");
        }

        ushort id = (ushort)((message[0] << 8) | message[1]);
        bool isResponse = (message[2] & 0x80) != 0;
        int qd = (message[4] << 8) | message[5];
        int an = (message[6] << 8) | message[7];

        int offset = 12;

        // Skip the question section (names may contain compression pointers).
        for (int i = 0; i < qd && offset < message.Length; i++)
        {
            SkipName(message, ref offset);
            offset += 4; // type + class
        }

        List<DnsAnswer> answers = [];
        List<string> answerNames = [];

        for (int i = 0; i < an && offset + 10 <= message.Length; i++)
        {
            string name = ReadName(message, ref offset);
            ushort type = (ushort)((message[offset] << 8) | message[offset + 1]);
            offset += 2 + 2; // type + class
            uint ttl = (uint)((message[offset] << 24) | (message[offset + 1] << 16)
                | (message[offset + 2] << 8) | message[offset + 3]);
            offset += 4;
            int rdlength = (message[offset] << 8) | message[offset + 1];
            offset += 2;

            if (offset + rdlength > message.Length)
            {
                break;
            }

            byte[] rdata = message[offset..(offset + rdlength)];
            offset += rdlength;

            answers.Add(new DnsAnswer(name, type, ttl, rdata));
            answerNames.Add(name);
        }

        return new ParsedDnsResponse(id, isResponse, qd, an, answers, answerNames);
    }

    public static string ReadName(byte[] message, ref int offset)
    {
        List<string> labels = [];
        int jumps = 0;
        int cursor = offset;
        bool jumped = false;
        int endOffset = offset;

        while (true)
        {
            if (cursor >= message.Length)
            {
                break;
            }

            int length = message[cursor];

            if (length == 0)
            {
                cursor++;
                if (!jumped)
                {
                    endOffset = cursor;
                }
                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                int pointer = ((length & 0x3F) << 8) | message[cursor + 1];
                if (!jumped)
                {
                    endOffset = cursor + 2;
                }
                cursor = pointer;
                jumped = true;
                if (++jumps > 16)
                {
                    break;
                }
                continue;
            }

            int count = length;
            cursor++;
            labels.Add(EncodingAscii(message, cursor, count));
            cursor += count;
        }

        offset = endOffset;
        return labels.Count == 0 ? "." : string.Join('.', labels);
    }

    private static void SkipName(byte[] message, ref int offset)
    {
        ReadName(message, ref offset);
    }

    private static string EncodingAscii(byte[] message, int start, int count)
    {
        char[] chars = new char[count];
        for (int i = 0; i < count; i++)
        {
            chars[i] = (char)message[start + i];
        }
        return new string(chars);
    }

    /// <summary>Extracts IPv4 addresses from A records.</summary>
    public static List<(string Name, System.Net.IPAddress Address, uint Ttl)> ExtractIpv4(
        ParsedDnsResponse response)
    {
        List<(string, System.Net.IPAddress, uint)> result = [];

        foreach (DnsAnswer answer in response.Answers)
        {
            if (answer.Type == TypeA && answer.Rdata.Length == 4)
            {
                result.Add((
                    answer.Name,
                    new System.Net.IPAddress(answer.Rdata),
                    answer.Ttl));
            }
        }

        return result;
    }
}
