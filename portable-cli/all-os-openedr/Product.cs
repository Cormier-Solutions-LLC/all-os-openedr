using System.Net;
using System.Net.Http.Headers;

internal static class Product
{
    internal const string Id = "all-os-openedr";
    internal static readonly Command[] Commands =
    [
        new("inspect", "events.jsonl", "Count observations, repeated event IDs and stream gaps", ["events.jsonl"], false),
        new("events", "origin", "Summarize recent events through the authorized read-only manager API",
            ["https://openedr.example"], false),
        new("status", "origin agent-id", "Read the last indexed health report and a 25-event window",
            ["https://openedr.example", "007"], false),
        new("query", "origin agent-id limit", "Read redacted evidence for one agent (1 to 100 events)",
            ["https://openedr.example", "007", "50"], false),
        new("export", "origin agent-id limit output.json", "Preview or save a new redacted evidence file",
            ["https://openedr.example", "007", "50", "evidence.json"], true)
    ];

    static async Task<JsonDocument> ReadManagerAsync(string origin, string path, CancellationToken ct)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var server) ||
            (server.Scheme != Uri.UriSchemeHttps && !(server.IsLoopback && server.Scheme == Uri.UriSchemeHttp)) ||
            server.AbsolutePath != "/" || server.Query.Length > 0 || server.Fragment.Length > 0 || server.UserInfo.Length > 0)
            throw new Problem("Use the trusted manager HTTPS origin without a path.");
        var token = Environment.GetEnvironmentVariable("OPENEDR_MANAGER_TOKEN");
        Require(token is { Length: >= 32 and <= 4096 } && token.All(c => c is >= '!' and <= '~'),
            "Provide an existing read-only manager credential through OPENEDR_MANAGER_TOKEN.");
        using var client = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = !server.IsLoopback
        })
        { Timeout = TimeSpan.FromSeconds(10), MaxResponseContentBufferSize = 1024 * 1024 };
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(server, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await client.SendAsync(request, ct);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new Problem("The manager denied access. Check the authorized read-only credential.");
        if (!response.IsSuccessStatusCode) throw new HttpRequestException("The manager did not return evidence.");
        return await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
    }

    static object Recent(string origin)
    {
        using var document = ReadManagerAsync(origin, "/v1/events", Token).GetAwaiter().GetResult();
        var summary = new TelemetrySummary();
        foreach (var item in document.RootElement.GetProperty("events").EnumerateArray())
            summary.Add(item);
        return summary.Result();
    }

    static object Agent(string command, string[] args)
    {
        Require(args[1].Length is >= 1 and <= 16 && args[1].All(char.IsAsciiDigit), "Use a numeric agent ID.");
        var limit = 25;
        if (command != "status")
            Require(int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out limit)
                && limit is >= 1 and <= 100, "Choose a limit from 1 to 100.");
        var path = FormattableString.Invariant($"/v1/agents/{args[1]}/summary?limit={limit}");
        using var doc = ReadManagerAsync(args[0], path, Token).GetAwaiter().GetResult();
        var root = doc.RootElement;
        const string invalid = "Invalid manager evidence.";
        int Count(string key)
        {
            int value = root.GetProperty(key).GetInt32();
            Require(value >= 0 && value <= limit, invalid);
            return value;
        }
        string State(string key, params string[] allowed)
        {
            string? value = root.GetProperty(key).GetString();
            Require(value == "unknown" || allowed.Contains(value), invalid);
            return value!;
        }

        var events = Count("events");
        var observations = Count("observations");
        var duplicates = Count("duplicates");
        var gaps = Count("gaps");
        var telemetry = gaps > 0 ? "incomplete" : observations > 0 ? "observed" : "unknown";
        Require(root.GetProperty("schema").GetInt32() == 1 && root.GetProperty("limit").GetInt32() == limit
            && events + duplicates <= limit && observations + gaps <= events && (events > 0 || duplicates == 0)
            && root.GetProperty("telemetry").GetString() == telemetry, invalid);
        var reportedAt = root.GetProperty("reportedAt").GetString();
        Require(reportedAt == null || DateTimeOffset.TryParseExact(reportedAt,
            ["yyyy-MM-dd'T'HH:mm:ss'+00:00'", "yyyy-MM-dd'T'HH:mm:ss.ffffff'+00:00'"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _), invalid);
        var report = new
        {
            schema = 1, limit, events, observations, duplicates, gaps, telemetry, reportedAt,
            healthFreshness = root.TryGetProperty("healthFreshness", out _)
                ? State("healthFreshness", "fresh", "stale") : "unknown",
            agentHealth = State("agentHealth", "ready", "degraded"),
            localProtection = State("localProtection", "ready", "degraded"),
            sensors = State("sensors", "ready", "degraded"),
            forwarder = State("forwarder", "connected", "disconnected", "pending", "state_stale",
                "service_inactive", "service_unavailable", "state_invalid", "state_changing", "state_unavailable"),
            integrityPolicy = State("integrityPolicy", "enforcing", "intake_read_enforcing", "not_enforced", "approved_probe_failed",
                "probes_unavailable", "probe_failed", "execution_volume_unavailable", "execution_volume_unconfigured",
                "intake_read_required", "intake_read_unverified", "intake_read_probe_failed",
                "intake_read_checks_incomplete", "intake_read_not_enforced"),
            enrollment = State("enrollment"), agentVersion = State("agentVersion")
        };
        Require(reportedAt != null || (report.healthFreshness == "unknown"
            && report.agentHealth == "unknown" && report.localProtection == "unknown"
            && report.sensors == "unknown" && report.forwarder == "unknown" && report.integrityPolicy == "unknown"), invalid);
        if (command != "export") return report;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
        if (Apply) SaveNew(args[3], bytes);
        return new { report, sha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes)), saved = Apply };
    }

    sealed class TelemetrySummary
    {
        private readonly HashSet<string> ids = new(StringComparer.Ordinal);
        private int duplicates, observations, gaps;

        internal void Add(JsonElement item)
        {
            Token.ThrowIfCancellationRequested();
            var schema = item.GetProperty("openedr_schema");
            Require(item.GetProperty("openedr_source").GetString() == "all-os-openedr" &&
                (schema.ValueKind == JsonValueKind.Number && schema.TryGetInt32(out int version) && version == 1 ||
                    schema.ValueKind == JsonValueKind.String && schema.GetString() == "1"),
                "Supply Linux preview v1 events.");
            var id = item.GetProperty("openedr_event_id").GetString();
            Require(!string.IsNullOrWhiteSpace(id), "Include anonymized stable event ids.");
            if (!ids.Add(id!)) { duplicates++; return; }
            switch (item.GetProperty("openedr_event").GetString())
            {
                case "process.observed": observations++; break;
                case "process.stream_gap": gaps++; break;
            }
        }

        internal object Result() => new { events = ids.Count, observations, duplicates, gaps, agentHealth = "unknown",
            telemetry = gaps > 0 ? "incomplete" : observations == 0 ? "unknown" : "observed" };
    }

    internal static object Run(string command, string[] args)
    {
        if (command == "events") return Recent(args[0]);
        if (command is "status" or "query" or "export") return Agent(command, args);
        var summary = new TelemetrySummary();
        Require(new FileInfo(args[0]).Length <= 67108864, "Choose a redacted segment up to 64 MiB.");
        foreach (var line in File.ReadLines(args[0]))
        {
            Token.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(line)) continue;
            using var row = JsonDocument.Parse(line);
            summary.Add(row.RootElement);
        }
        return summary.Result();
    }
}
