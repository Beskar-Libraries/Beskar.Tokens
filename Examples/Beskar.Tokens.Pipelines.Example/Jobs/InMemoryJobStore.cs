using System.Collections.Concurrent;

namespace Beskar.Tokens.Pipelines.Example.Jobs;

/// <summary>
/// Thread-safe in-memory job repository backing the <c>Beskar.Pipelines</c> example endpoints.
/// </summary>
public sealed class InMemoryJobStore
{
   private readonly ConcurrentDictionary<string, JobRecord> _jobs = new(StringComparer.Ordinal);
   private int _eventsObserved;

   /// <summary>Gets the number of <see cref="JobDispatchedEvent"/> notifications processed by local event handlers.</summary>
   public int EventsObserved => Volatile.Read(ref _eventsObserved);

   /// <summary>Saves <paramref name="record"/>.</summary>
   public void Add(JobRecord record)
      => _jobs[BuildKey(record.TenantId, record.ProjectId, record.JobId)] = record;

   /// <summary>Attempts to retrieve a job scoped to <paramref name="tenantId"/> and <paramref name="projectId"/>.</summary>
   public bool TryGet(string tenantId, string projectId, string jobId, out JobRecord? record)
      => _jobs.TryGetValue(BuildKey(tenantId, projectId, jobId), out record);

   /// <summary>Increments the observed domain event counter.</summary>
   public void RecordEvent()
      => Interlocked.Increment(ref _eventsObserved);

   private static string BuildKey(string tenantId, string projectId, string jobId)
      => $"{tenantId}|{projectId}|{jobId}";
}
