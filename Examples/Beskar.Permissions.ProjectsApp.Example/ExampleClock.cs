namespace Beskar.Permissions.ProjectsApp.Example;

/// <summary>
/// Controllable <see cref="TimeProvider"/> used by the BeskarForge example to demonstrate deterministic JIT override expiry.
/// </summary>
public sealed class ExampleClock : TimeProvider
{
   private DateTimeOffset _utcNow;

   /// <summary>Initializes a new <see cref="ExampleClock"/>.</summary>
   public ExampleClock(DateTimeOffset startUtc)
   {
      _utcNow = startUtc;
   }

   /// <inheritdoc />
   public override DateTimeOffset GetUtcNow() => _utcNow;

   /// <summary>Advances the clock by <paramref name="delta"/>.</summary>
   public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
}
