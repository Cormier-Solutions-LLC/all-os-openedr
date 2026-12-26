using System.Net;
using System.Net.Http.Headers;

internal static class Product
{
    internal const string Id = "all-os-openedr";
    internal static readonly Command[] Commands =
    [
        new("inspect", "events.jsonl", "Count observations, repeated event IDs and stream gaps", ["events.jsonl"], false),
        new("events", "origin", "Summarize recent events through the authorized read-only manager API",
            ["https://openedr.example"], false)
    ];

    static async Task<object> ReadManagerAsync(string origin, CancellationToken ct)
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
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(server, "/v1/events"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var response = await client.SendAsync(request, ct);
        if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new Problem("The manager denied access. Check the authorized read-only credential.");
        if (!response.IsSuccessStatusCode) throw new HttpRequestException("The manager did not return events.");
        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var summary = new TelemetrySummary();
        foreach (var item in document.RootElement.GetProperty("events").EnumerateArray())
            summary.Add(item);
        return summary.Result();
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
        if (command == "events") return ReadManagerAsync(args[0], Token).GetAwaiter().GetResult();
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
