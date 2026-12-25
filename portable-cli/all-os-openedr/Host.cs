global using System.Text.Json;
global using System.Globalization;
global using static Portable;
using System.Text;

internal sealed record Command(string Name, string Arguments, string Summary, string[] Example, bool Changes = false);
internal sealed class Problem(string message) : Exception(message);

internal static class Portable
{
    internal static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    static readonly CancellationTokenSource Stop = new();
    internal static CancellationToken Token => Stop.Token;
    internal static bool Apply { get; private set; }
    static bool json;
    static string action = "help";

    internal static void Require(bool condition, string hint)
    {
        if (!condition) throw new Problem(hint);
    }

    internal static T Read<T>(string path)
    {
        using var input = File.OpenRead(path);
        Require(input.Length <= 67108864, "Choose an export up to 64 MiB.");
        return JsonSerializer.DeserializeAsync<T>(input, Web, Token).AsTask().GetAwaiter().GetResult()
            ?? throw new Problem("Provide a nonempty export like the example.");
    }

    internal static void Progress(string stage) =>
        Console.Error.WriteLine(json ? JsonSerializer.Serialize(new { version = 1, action, stage }) : stage);

    internal static void SaveNew(string path, byte[] data)
    {
        var full = Path.GetFullPath(path);
        var temp = full + "." + Guid.NewGuid() + ".tmp";
        try
        {
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
                output.Write(data);
            Token.ThrowIfCancellationRequested();
            File.Move(temp, full);
        }
        finally { File.Delete(temp); }
    }

    static string Format(JsonElement item, string indent = "")
    {
        if (item.ValueKind == JsonValueKind.Object)
            return string.Join("\n", item.EnumerateObject().Select(p => indent + p.Name + "  " +
                (p.Value.ValueKind is JsonValueKind.Array or JsonValueKind.Object ? "\n" : "") + Format(p.Value, indent + "  ")));
        if (item.ValueKind == JsonValueKind.Array)
            return item.GetArrayLength() == 0 ? indent + "(none)" :
                string.Join("\n", item.EnumerateArray().Select(x => x.ValueKind == JsonValueKind.Object
                    ? Format(x, indent) : indent + "- " + Format(x)));
        return item.ValueKind == JsonValueKind.Null ? "unknown" : string.Concat(item.ToString().Where(c => !char.IsControl(c)));
    }

    static int Finish(int code, object? result, string? hint = null)
    {
        if (json)
            Console.WriteLine(JsonSerializer.Serialize(new { version = 1, product = Product.Id, action, ok = code == 0,
                result, error = hint == null ? null : new { code, message = hint } }, Web));
        else if (hint != null) Console.Error.WriteLine(hint);
        else Console.WriteLine(Format(JsonSerializer.SerializeToElement(result, Web)));
        return code;
    }

    static int Main(string[] args)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        Console.OutputEncoding = new UTF8Encoding(false);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; Stop.Cancel(); };
        json = args.Contains("--json");
        string[] flags = ["--json", "--non-interactive", "--apply", "--preview", "--help"];
        var words = args.Where(x => !flags.Contains(x)).ToArray();
        Apply = args.Contains("--apply");
        if (args.Except(words).Any(f => args.Count(x => x == f) > 1) || Apply && args.Contains("--preview")
            || words.Any(w => w.StartsWith("--", StringComparison.Ordinal)))
            return Finish(2, null, "Check flags with --help. Choose either preview or apply.");
        var cmd = Product.Commands.SingleOrDefault(c => c.Name == words.FirstOrDefault());
        if (words.Length == 0 || words[0] is "discover" or "help" || args.Contains("--help"))
        {
            if (Apply || words.Length > 1 || words.Length == 1 && cmd == null && words[0] is not ("help" or "discover"))
                return Finish(2, null, "Use --help or discover --json.");
            var commands = cmd == null ? Product.Commands : [cmd];
            if (json) return Finish(0, new { commands, flags, defaultMode = "preview", prompts = false });
            Console.WriteLine(Product.Id + " • portable CLI v1\nUse discover --json for scripts. No prompts, including with --non-interactive.");
            Console.WriteLine("Changes default to --preview. Review the result before repeating with --apply.\n");
            foreach (var c in commands)
                Console.WriteLine($"{c.Name} {c.Arguments}  {c.Summary}{(c.Changes ? " [preview/apply]" : "")}\n  dotnet bin/Release/net10.0/{Product.Id}.dll {c.Name} {string.Join(' ', c.Example)}");
            return 0;
        }
        if (cmd == null) return Finish(2, null, "Unknown command. Run --help for examples.");
        action = cmd.Name;
        if (words.Length != cmd.Example.Length + 1 || !cmd.Changes && Apply)
            return Finish(2, null, $"Use {action} {cmd.Arguments}. See {action} --help.");
        try
        {
            Progress("started");
            var result = Product.Run(action, words[1..]);
            if (!Apply) Token.ThrowIfCancellationRequested();
            var code = Finish(0, result);
            Progress("completed");
            return code;
        }
        catch (OperationCanceledException) when (!Token.IsCancellationRequested)
        { return Finish(5, null, "Operation timed out. Check connectivity and retry."); }
        catch (OperationCanceledException) { return Finish(130, null, "Cancelled. Check status before retrying."); }
        catch (Problem e) { return Finish(3, null, e.Message); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { return Finish(4, null, "Check paths, available space and permissions. Close conflicting writers and retry."); }
        catch (Exception e) when (e is HttpRequestException or TimeoutException)
        { return Finish(5, null, "Check the service connection and retry."); }
        catch (JsonException)
        { return Finish(3, null, $"Invalid JSON for {action}. Compare with the example from {action} --help."); }
        catch (Exception)
        { return Finish(3, null, $"Check the input format and prerequisites in README.md for {action}."); }
    }
}
