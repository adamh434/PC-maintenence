using System.Collections.Concurrent;
using LocalRmm.Models;

namespace LocalRmm.Services;

public sealed class JobService
{
    private readonly ConcurrentDictionary<string, JobState> _jobs = new();
    private readonly DatabaseService _database;

    public JobService(DatabaseService database) => _database = database;

    public string Start(Func<CancellationToken, Task<ActionResult>> work, string? action = null, string? label = null)
    {
        var id = Guid.NewGuid().ToString("N");
        _jobs[id] = new JobState();
        _ = Task.Run(async () =>
        {
            try
            {
                var result = await work(CancellationToken.None);
                if (action is not null)
                {
                    var logged = await _database.LogActionAsync(action, label ?? action, result.Output, result.Extra);
                    result.Extra.TryAdd("status", logged.Result);
                    result.Extra.TryAdd("detail", logged.Summary);
                    if (logged.Diff is not null) result.Extra["diff"] = logged.Diff;
                }
                _jobs[id] = new JobState { Status = "done", Output = result.Output, Extra = result.Extra };
            }
            catch (Exception exception)
            {
                var output = $"[Error] {exception.Message}";
                if (action is not null)
                    await _database.LogActionAsync(action, label ?? action, output,
                        new Dictionary<string, object?> { ["status"] = "error" });
                _jobs[id] = new JobState { Status = "error", Output = output };
            }
        });
        return id;
    }

    public bool TryGet(string id, out JobState? state) => _jobs.TryGetValue(id, out state);
}
