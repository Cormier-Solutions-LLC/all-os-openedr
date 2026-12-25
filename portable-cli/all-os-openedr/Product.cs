
internal static class Product
{
    internal const string Id = "all-os-openedr";
    internal static readonly Command[] Commands =
    [
        new("inspect", "events.jsonl", "Count observations, repeated event IDs and stream gaps", ["events.jsonl"], false)
    ];

    internal static object Run(string command, string[] args)
    {
        int duplicates = 0, observations = 0, gaps = 0;
        var ids = new HashSet<string>(StringComparer.Ordinal);
        Require(new FileInfo(args[0]).Length <= 67108864, "Choose a redacted segment up to 64 MiB.");
        foreach (var line in File.ReadLines(args[0]))
        {
            Token.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(line)) continue;
            using var row = JsonDocument.Parse(line);
            var item = row.RootElement;
            Require(item.GetProperty("openedr_source").GetString() == "all-os-openedr" &&
                item.GetProperty("openedr_schema").GetInt32() == 1, "Supply Linux preview v1 events in JSON Lines.");
            var id = item.GetProperty("openedr_event_id").GetString();
            Require(!string.IsNullOrWhiteSpace(id), "Include anonymized stable event ids.");
            if (!ids.Add(id!)) { duplicates++; continue; }
            switch (item.GetProperty("openedr_event").GetString())
            {
                case "process.observed": observations++; break;
                case "process.stream_gap": gaps++; break;
            }
        }
        return new { events = ids.Count, observations, duplicates, gaps, agentHealth = "unknown",
            telemetry = gaps > 0 ? "incomplete" : observations == 0 ? "unknown" : "observed" };
    }
}
