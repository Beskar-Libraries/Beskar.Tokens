namespace Beskar.Tokens.Tests.Fixtures;

internal sealed class DeterministicTestClock(DateTimeOffset start) : TimeProvider
{
   private DateTimeOffset _utcNow = start;

   public override DateTimeOffset GetUtcNow()
      => _utcNow;

   public void Advance(TimeSpan delta)
      => _utcNow = _utcNow.Add(delta);

   public void SetUtcNow(DateTimeOffset utcNow)
      => _utcNow = utcNow;
}
