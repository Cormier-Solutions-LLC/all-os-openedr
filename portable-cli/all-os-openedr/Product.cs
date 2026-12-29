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
        new("fleet", "origin agent-ids", "Read protection health for 1 to 50 comma-separated agent IDs",
            ["https://openedr.example", "007,042"], false),
        new("fleet-export", "origin agent-ids output.json", "Preview or save ordered fleet health without agent IDs",
            ["https://openedr.example", "007,042", "health.json"], true),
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

    const string InvalidEvidence = "Invalid manager evidence.";

    static bool ValidAgentId(string value) => value.Length is >= 1 and <= 16 && value.All(char.IsAsciiDigit);

    static string HealthState(JsonElement row, string key, params string[] allowed)
    {
        string? value = row.GetProperty(key).GetString();
        Require(value == "unknown" || allowed.Contains(value), InvalidEvidence);
        return value!;
    }

    static string OptionalHealthState(JsonElement row, string key, params string[] allowed) =>
        row.TryGetProperty(key, out _) ? HealthState(row, key, allowed) : "unknown";

    static string BrokerHealth(JsonElement row, string key) => OptionalHealthState(row, key,
        "ready", "not_configured", "broker_unavailable", "broker_peer_untrusted", "broker_protocol_error",
        "policy_invalid", "catalog_invalid", "execution_volume_unavailable", "execution_volume_mismatch",
        "intake_unavailable", "intake_executable", "control_unavailable", "audit_unavailable", "local_blocks_unavailable",
        "sandbox_backend_unavailable", "sandbox_filter_unavailable", "sandbox_timeout", "sandbox_failed",
        "runtime_unavailable", "canary_failed", "filesystem_isolation_failed", "network_isolation_failed",
        "process_isolation_failed");

    static string WorkspaceProtection(JsonElement row) => OptionalHealthState(row, "workspaceProtection",
        "enforcing", "not_configured", "workspace_not_covered", "interpreter_not_covered",
        "profile_not_enforced", "profile_unverified", "policy_unverified", "kernel_rule_mismatch");

    static string NativeApprovals(JsonElement row) => OptionalHealthState(row, "nativeApprovals",
        "consistent", "denied_approval_present", "policy_unverified", "not_configured");

    static string StopState(JsonElement row, string key) => OptionalHealthState(row, key,
        "clear", "pending", "superseded", "policy_unverified");

    static string Sensors(JsonElement row) => HealthState(row, "sensors", "ready", "degraded");

    static string Forwarder(JsonElement row) => HealthState(row, "forwarder", "connected", "disconnected", "pending", "state_stale",
                "service_inactive", "service_unavailable", "state_invalid", "state_changing", "state_unavailable");

    static string IntegrityPolicy(JsonElement row) => HealthState(row, "integrityPolicy", "enforcing", "intake_read_enforcing", "not_enforced", "approved_probe_failed",
                "probes_unavailable", "probe_failed", "execution_volume_unavailable", "execution_volume_unconfigured",
                "intake_read_required", "intake_read_unverified", "intake_read_probe_failed",
                "intake_read_checks_incomplete", "intake_read_not_enforced");

    static string? ReportedAt(JsonElement row)
    {
        var stamp = row.GetProperty("reportedAt").GetString();
        Require(stamp == null || DateTimeOffset.TryParseExact(stamp,
            ["yyyy-MM-dd'T'HH:mm:ss'+00:00'", "yyyy-MM-dd'T'HH:mm:ss.ffffff'+00:00'"],
            CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _), InvalidEvidence);
        return stamp;
    }

    static object Fleet(string origin, string selection, string? output = null)
    {
        Require(selection.Length <= 849, "Use 1 to 50 comma-separated numeric agent IDs.");
        var agentIds = selection.Split(',');
        Require(agentIds.Length is >= 1 and <= 50 && agentIds.All(ValidAgentId)
            && agentIds.Distinct(StringComparer.Ordinal).Count() == agentIds.Length,
            "Use 1 to 50 distinct comma-separated numeric agent IDs.");
        using var doc = ReadManagerAsync(origin, "/v1/fleet/health?agents=" + selection, Token).GetAwaiter().GetResult();
        var root = doc.RootElement;
        var agents = root.GetProperty("agents");
        Require(root.GetProperty("schema").GetInt32() == 1 && agents.GetArrayLength() == agentIds.Length, InvalidEvidence);
        var reports = new List<object>(agentIds.Length);
        foreach (var row in agents.EnumerateArray())
        {
            var agentId = row.GetProperty("agentId").GetString();
            Require(agentId == agentIds[reports.Count], InvalidEvidence);
            var reportedAt = ReportedAt(row);
            var healthFreshness = HealthState(row, "healthFreshness", "fresh", "stale");
            var agentHealth = HealthState(row, "agentHealth", "ready", "degraded");
            var localProtection = HealthState(row, "localProtection", "ready", "degraded");
            var launchBroker = BrokerHealth(row, "launchBroker");
            var intakeBroker = BrokerHealth(row, "intakeBroker");
            var workspaceProtection = WorkspaceProtection(row);
            var sensors = row.TryGetProperty("sensors", out _) ? Sensors(row) : "unknown";
            var forwarder = row.TryGetProperty("forwarder", out _) ? Forwarder(row) : "unknown";
            var integrityPolicy = row.TryGetProperty("integrityPolicy", out _) ? IntegrityPolicy(row) : "unknown";
            var nativeApprovals = NativeApprovals(row);
            var signedStops = StopState(row, "signedStops");
            var localStops = StopState(row, "localStops");
            Require(reportedAt != null || (healthFreshness == "unknown"
                && agentHealth == "unknown" && localProtection == "unknown"
                && launchBroker == "unknown" && intakeBroker == "unknown"
                && sensors == "unknown" && forwarder == "unknown" && integrityPolicy == "unknown"
                && workspaceProtection == "unknown" && nativeApprovals == "unknown"
                && signedStops == "unknown" && localStops == "unknown"), InvalidEvidence);
            if (output == null)
                reports.Add(new { agentId, reportedAt, healthFreshness, agentHealth, localProtection, launchBroker, intakeBroker,
                    workspaceProtection, nativeApprovals, signedStops, localStops, sensors, forwarder, integrityPolicy });
            else
                reports.Add(new { reportedAt, healthFreshness, agentHealth, localProtection, launchBroker, intakeBroker,
                    workspaceProtection, nativeApprovals, signedStops, localStops, sensors, forwarder, integrityPolicy });
        }
        var report = new { schema = 1, agents = reports };
        return output == null ? report : Export(report, output);
    }

    static object Agent(string command, string[] args)
    {
        Require(ValidAgentId(args[1]), "Use a numeric agent ID.");
        var limit = 25;
        if (command != "status")
            Require(int.TryParse(args[2], NumberStyles.None, CultureInfo.InvariantCulture, out limit)
                && limit is >= 1 and <= 100, "Choose a limit from 1 to 100.");
        var path = FormattableString.Invariant($"/v1/agents/{args[1]}/summary?limit={limit}");
        using var doc = ReadManagerAsync(args[0], path, Token).GetAwaiter().GetResult();
        var root = doc.RootElement;
        int Count(string key)
        {
            int value = root.GetProperty(key).GetInt32();
            Require(value >= 0 && value <= limit, InvalidEvidence);
            return value;
        }
        string State(string key, params string[] allowed) => HealthState(root, key, allowed);

        var events = Count("events");
        var observations = Count("observations");
        var duplicates = Count("duplicates");
        var gaps = Count("gaps");
        var telemetry = gaps > 0 ? "incomplete" : observations > 0 ? "observed" : "unknown";
        Require(root.GetProperty("schema").GetInt32() == 1 && root.GetProperty("limit").GetInt32() == limit
            && events + duplicates <= limit && observations + gaps <= events && (events > 0 || duplicates == 0)
            && root.GetProperty("telemetry").GetString() == telemetry, InvalidEvidence);
        var reportedAt = ReportedAt(root);
        var report = new
        {
            schema = 1, limit, events, observations, duplicates, gaps, telemetry, reportedAt,
            healthFreshness = root.TryGetProperty("healthFreshness", out _)
                ? State("healthFreshness", "fresh", "stale") : "unknown",
            agentHealth = State("agentHealth", "ready", "degraded"),
            localProtection = State("localProtection", "ready", "degraded"),
            launchBroker = BrokerHealth(root, "launchBroker"),
            intakeBroker = BrokerHealth(root, "intakeBroker"),
            workspaceProtection = WorkspaceProtection(root),
            nativeApprovals = NativeApprovals(root),
            signedStops = StopState(root, "signedStops"),
            localStops = StopState(root, "localStops"),
            sensors = Sensors(root),
            forwarder = Forwarder(root),
            integrityPolicy = IntegrityPolicy(root),
            enrollment = State("enrollment"), agentVersion = State("agentVersion")
        };
        Require(reportedAt != null || (report.healthFreshness == "unknown"
            && report.agentHealth == "unknown" && report.localProtection == "unknown"
            && report.launchBroker == "unknown" && report.intakeBroker == "unknown"
            && report.workspaceProtection == "unknown" && report.nativeApprovals == "unknown"
            && report.signedStops == "unknown" && report.localStops == "unknown"
            && report.sensors == "unknown"
            && report.forwarder == "unknown" && report.integrityPolicy == "unknown"), InvalidEvidence);
        return command == "export" ? Export(report, args[3]) : report;
    }

    static object Export(object report, string output)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(report);
        if (Apply) SaveNew(output, bytes);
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
        if (command == "fleet") return Fleet(args[0], args[1]);
        if (command == "fleet-export") return Fleet(args[0], args[1], args[2]);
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
